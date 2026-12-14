// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
#include <util/process/contained_child.h>

#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <system_error>
#include <thread>
#ifdef WIN32
#include <util/utf16.h>
#endif

namespace util {

std::string WindowsCommandLine(const std::vector<std::string>& argv)
{
    std::string cmdline;
    for (const std::string& arg : argv) {
        if (!cmdline.empty()) cmdline += ' ';
        // Quote only when the splitter would otherwise mis-read the argument.
        // Quoting everything would work too, but an operator reading the command
        // in a log should see the path they configured.
        if (!arg.empty() && arg.find_first_of(" \t\n\v\"") == std::string::npos) {
            cmdline += arg;
            continue;
        }
        cmdline += '"';
        size_t i = 0;
        while (i < arg.size()) {
            size_t backslashes = 0;
            while (i < arg.size() && arg[i] == '\\') { ++backslashes; ++i; }
            if (i == arg.size()) {
                // These backslashes now sit against the closing quote. Undoubled,
                // they would escape it, and everything after this argument --
                // including the next one -- would be swallowed into it.
                cmdline.append(backslashes * 2, '\\');
                break;
            }
            // Backslashes are literal unless they precede a quote, in which case
            // they are halved by the splitter; the quote itself needs one more.
            cmdline.append(arg[i] == '"' ? backslashes * 2 + 1 : backslashes, '\\');
            cmdline += arg[i];
            ++i;
        }
        cmdline += '"';
    }
    return cmdline;
}

SpawnFault SpawnFaultFromEnv(const char* env_var)
{
    const char* f = std::getenv(env_var);
    if (!f) return SpawnFault::kNone;
    if (std::strcmp(f, "pipe") == 0) return SpawnFault::kPipe;
    if (std::strcmp(f, "spawn") == 0) return SpawnFault::kSpawn;
    if (std::strcmp(f, "containment") == 0) return SpawnFault::kContainment;
    return SpawnFault::kNone;
}

} // namespace util

// The per-platform half. Guarded exactly as the solver bridge guarded it: the
// #ifdef closes the namespace, includes the platform headers, and reopens it, so
// that no platform header is pulled into the shared translation unit above.
#ifndef WIN32

#include <atomic>
#include <cerrno>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <sys/wait.h>
#include <unistd.h>

namespace util {

namespace {
int CloseOnExecPipe(int fds[2])
{
#if defined(__linux__) || defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__) || defined(__DragonFly__)
    return pipe2(fds, O_CLOEXEC);
#else
    if (pipe(fds) != 0) return -1;
    if (fcntl(fds[0], F_SETFD, FD_CLOEXEC) == 0 &&
        fcntl(fds[1], F_SETFD, FD_CLOEXEC) == 0) {
        return 0;
    }
    const int saved_errno = errno;
    close(fds[0]);
    close(fds[1]);
    errno = saved_errno;
    return -1;
#endif
}

void CloseFdPair(int fds[2])
{
    for (int i = 0; i < 2; ++i) {
        if (fds[i] >= 0) close(fds[i]);
        fds[i] = -1;
    }
}

// The stdin writer. The descriptor is non-blocking and every wait on it is a
// short poll, so `stop` ends the thread within one slice however the child
// treats its input -- even a process outside the group that somehow holds the
// read end cannot hold this thread, or the destructor that joins it. A child
// that exits or closes its input turns the next write into EPIPE, and the
// SIGPIPE that comes with it is blocked here, in this thread only: it is
// discarded with the thread rather than delivered to a process that may not
// ignore it.
void FeedStdin(int fd, const std::string data, std::atomic<bool>* stop)
{
    sigset_t pipe_only;
    sigemptyset(&pipe_only);
    sigaddset(&pipe_only, SIGPIPE);
    pthread_sigmask(SIG_BLOCK, &pipe_only, nullptr);
    constexpr int kStopPollMs = 100;
    size_t off = 0;
    while (off < data.size() && !stop->load(std::memory_order_acquire)) {
        struct pollfd pfd; pfd.fd = fd; pfd.events = POLLOUT; pfd.revents = 0;
        const int pr = poll(&pfd, 1, kStopPollMs);
        if (pr < 0) { if (errno == EINTR) continue; break; }
        if (pr == 0) continue;
        if ((pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) != 0) break;  // no reader left
        const ssize_t w = write(fd, data.data() + off, data.size() - off);
        if (w < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
            break;
        }
        off += static_cast<size_t>(w);
    }
    close(fd);  // end of stream for the child
}
} // namespace

struct ContainedChild::Impl {
    pid_t pid{-1};
    int stdout_fd{-1};
    bool reaped{false};
    bool group_gone{false};
    int exit_code{-1};
    std::thread stdin_writer;
    std::atomic<bool> stdin_stop{false};
};

std::unique_ptr<ContainedChild> ContainedChild::Spawn(const std::vector<std::string>& argv,
                                                      ChildStdout stdout_mode,
                                                      SpawnFault inject,
                                                      std::string stdin_data)
{
    if (argv.empty()) return nullptr;

    // A real argument vector for execvp, not a command string for a shell. It
    // used to be interpolated into `/bin/sh -c`, which made `;` `|` `&` `` ` ``
    // and `$( )` in an operator's path live, and split any path containing a
    // space into separate words. Built here, before the fork, because the child
    // side of a fork in a threaded process may not allocate.
    std::vector<char*> cargv;
    cargv.reserve(argv.size() + 1);
    for (const std::string& arg : argv) cargv.push_back(const_cast<char*>(arg.c_str()));
    cargv.push_back(nullptr);

    // Spawn may run on several worker threads at once. Every pipe is born
    // close-on-exec so a different child cannot keep this child's stream open.
    // dup2 below clears the flag on the stdout copy that this child needs.
    const bool want_pipe = (stdout_mode == ChildStdout::kPipe);
    const bool feed = !stdin_data.empty();
    int fds[2] = {-1, -1};
    int in_fds[2] = {-1, -1};
    if (inject == SpawnFault::kPipe) return nullptr;
    if (want_pipe && CloseOnExecPipe(fds) != 0) return nullptr;
    if (feed && CloseOnExecPipe(in_fds) != 0) {
        CloseFdPair(fds);
        return nullptr;
    }

    // The POSIX analogue of Windows' CREATE_SUSPENDED. The child blocks here
    // until the parent has CONFIRMED the process group exists; EOF without the
    // go-ahead means the parent could not contain us and the child must never
    // exec, so an uncontainable child is never started rather than started and
    // then unkillable. This mattered most when /bin/sh forked the program into a
    // grandchild, and it still matters: an operator-supplied path is routinely a
    // wrapper, and a wrapper that does not exec puts the real program back out
    // of reach of anything but killpg.
    int sync_fds[2];
    if (CloseOnExecPipe(sync_fds) != 0) {
        CloseFdPair(fds);
        CloseFdPair(in_fds);
        return nullptr;
    }

    const pid_t pid = (inject == SpawnFault::kSpawn) ? -1 : fork();
    if (pid < 0) {
        CloseFdPair(fds);
        CloseFdPair(in_fds);
        close(sync_fds[0]); close(sync_fds[1]);
        return nullptr;
    }
    if (pid == 0) {
        // Child: own process group so a runaway (and anything it started) dies
        // as a unit.
        if (inject != SpawnFault::kContainment) setpgid(0, 0);
        close(sync_fds[1]);
        char go = 0;
        if (read(sync_fds[0], &go, 1) != 1 || go != 'g') _exit(126);
        close(sync_fds[0]);
        if (want_pipe) {
            dup2(fds[1], STDOUT_FILENO);
            close(fds[0]); close(fds[1]);
        }
        if (feed) {
            dup2(in_fds[0], STDIN_FILENO);
            close(in_fds[0]); close(in_fds[1]);
        }
        // Where the shell redirection `2>/dev/null` used to go. Child stderr is
        // diagnostic chatter; the exit code is what carries a fault. If
        // /dev/null cannot be opened, stderr is simply inherited -- noisier,
        // never wrong.
        const int devnull = open("/dev/null", O_WRONLY);
        if (devnull >= 0) {
            dup2(devnull, STDERR_FILENO);
            if (!want_pipe) dup2(devnull, STDOUT_FILENO);
            if (devnull > STDERR_FILENO) close(devnull);
        }
        execvp(cargv[0], cargv.data());
        _exit(127);
    }
    close(sync_fds[0]);
    if (inject != SpawnFault::kContainment) setpgid(pid, pid);  // race-free: set in both parent and child
    // Ask the kernel whether the group exists rather than trusting a return
    // value. The parent's setpgid legitimately fails with EACCES once the child
    // has execve'd -- the race the paired call above exists to cover -- so
    // treating its return as the answer would condemn a perfectly contained
    // child. The child is still blocked on the sync pipe here, so this reads the
    // settled state either way.
    const bool pgroup_ok = (inject != SpawnFault::kContainment) && getpgid(pid) == pid;
    if (!pgroup_ok) {
        close(sync_fds[1]);   // EOF: the child aborts before exec, so nothing ever runs
        kill(pid, SIGKILL);
        waitpid(pid, nullptr, 0);
        CloseFdPair(fds);
        CloseFdPair(in_fds);
        return nullptr;
    }
    const char go = 'g';
    const bool released = write(sync_fds[1], &go, 1) == 1;
    close(sync_fds[1]);
    if (!released) {
        killpg(pid, SIGKILL);
        waitpid(pid, nullptr, 0);
        CloseFdPair(fds);
        CloseFdPair(in_fds);
        return nullptr;
    }
    // Past this point the group is an invariant, so the kills below need no guard.
    if (want_pipe) close(fds[1]);
    if (feed) {
        close(in_fds[0]);  // the child's end; ours must not keep it open
        fcntl(in_fds[1], F_SETFL, fcntl(in_fds[1], F_GETFL) | O_NONBLOCK);
    }

    auto impl = std::make_unique<Impl>();
    impl->pid = pid;
    impl->stdout_fd = want_pipe ? fds[0] : -1;
    if (feed) {
        try {
            impl->stdin_writer = std::thread(FeedStdin, in_fds[1], std::move(stdin_data), &impl->stdin_stop);
        } catch (const std::system_error&) {
            // No writer, so the child would wait for input that never comes.
            close(in_fds[1]);
            killpg(pid, SIGKILL);
            waitpid(pid, nullptr, 0);
            if (want_pipe) close(fds[0]);
            return nullptr;
        }
    }
    return std::unique_ptr<ContainedChild>(new ContainedChild(std::move(impl)));
}

ContainedChild::ReadStatus ContainedChild::ReadStdout(char* buf, size_t buflen, int timeout_ms, size_t& got)
{
    got = 0;
    if (m_impl->stdout_fd < 0) return ReadStatus::kClosed;
    for (;;) {
        struct pollfd pfd; pfd.fd = m_impl->stdout_fd; pfd.events = POLLIN;
        const int pr = poll(&pfd, 1, timeout_ms);
        if (pr < 0) { if (errno == EINTR) continue; return ReadStatus::kClosed; }
        if (pr == 0) return ReadStatus::kTimeout;
        const ssize_t r = read(m_impl->stdout_fd, buf, buflen);
        if (r < 0) { if (errno == EINTR) continue; return ReadStatus::kClosed; }
        if (r == 0) return ReadStatus::kClosed;
        got = static_cast<size_t>(r);
        return ReadStatus::kData;
    }
}

bool ContainedChild::Exited()
{
    if (m_impl->reaped) return true;
    int wstatus = 0;
    const pid_t r = waitpid(m_impl->pid, &wstatus, WNOHANG);
    if (r != m_impl->pid) return false;
    m_impl->reaped = true;
    m_impl->exit_code = WIFEXITED(wstatus) ? WEXITSTATUS(wstatus) : -1;
    return true;
}

void ContainedChild::KillGroup()
{
    if (!m_impl->group_gone && killpg(m_impl->pid, SIGKILL) < 0 && errno == ESRCH) {
        m_impl->group_gone = true;
    }
}

int ContainedChild::Wait()
{
    if (m_impl->reaped) return m_impl->exit_code;
    int wstatus = 0;
    pid_t result;
    do {
        result = waitpid(m_impl->pid, &wstatus, 0);
    } while (result < 0 && errno == EINTR);
    m_impl->reaped = true;
    // ECHILD or another wait error means the leader is gone, but no exit code is known.
    m_impl->exit_code = result == m_impl->pid && WIFEXITED(wstatus) ? WEXITSTATUS(wstatus) : -1;
    return m_impl->exit_code;
}

ContainedChild::~ContainedChild()
{
    if (m_impl->stdout_fd >= 0) close(m_impl->stdout_fd);
    KillGroup();
    if (!m_impl->reaped) Wait();
    m_impl->stdin_stop.store(true, std::memory_order_release);
    if (m_impl->stdin_writer.joinable()) m_impl->stdin_writer.join();
}

} // namespace util

#else

#include <windows.h>

namespace util {

namespace {
// The stdin writer. WriteFile blocks while the pipe is full; it fails, and
// this thread ends, once the child has read everything or once no process
// holds the read end -- which the job kill guarantees, since only the child
// inherited it. The destructor kills the job before it joins.
void FeedStdin(HANDLE wr, const std::string data)
{
    constexpr size_t kChunk{1 << 16};
    size_t off = 0;
    while (off < data.size()) {
        const DWORD want = static_cast<DWORD>(std::min(data.size() - off, kChunk));
        DWORD n = 0;
        if (!WriteFile(wr, data.data() + off, want, &n, nullptr) || n == 0) break;
        off += n;
    }
    CloseHandle(wr);  // end of stream for the child
}
} // namespace

struct ContainedChild::Impl {
    HANDLE job{nullptr};
    HANDLE process{nullptr};
    HANDLE thread{nullptr};
    HANDLE stdout_rd{nullptr};
    HANDLE nul{INVALID_HANDLE_VALUE};
    bool exited{false};
    int exit_code{-1};
    std::thread stdin_writer;
};

// WHY A JOB OBJECT, now that there is no shell. The child used to be
// `cmd.exe /S /C "<program> ..."`, which made the real program a GRANDCHILD: a
// handle to the spawned process was a handle to the shell, and terminating it
// orphaned the program with the card pinned. The bridge now spawns directly, so
// that particular grandchild is gone, but the job object stays and is not
// belt-and-braces: an operator-supplied path is routinely a wrapper, a wrapper
// need not exec, and a CUDA process can spawn helpers of its own. A process
// handle kills one process; the job object kills the unit. It is the faithful
// analogue of POSIX setpgid + killpg. KILL_ON_JOB_CLOSE additionally guarantees
// no straggler survives an early return on any error path -- including this
// process dying without running its shutdown.
std::unique_ptr<ContainedChild> ContainedChild::Spawn(const std::vector<std::string>& argv,
                                                      ChildStdout stdout_mode,
                                                      SpawnFault inject,
                                                      std::string stdin_data)
{
    if (argv.empty()) return nullptr;
    const std::string cmdline = WindowsCommandLine(argv);
    const bool want_pipe = (stdout_mode == ChildStdout::kPipe);
    const bool feed = !stdin_data.empty();

    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;

    HANDLE rd = nullptr, wr = nullptr;
    if (inject == SpawnFault::kPipe) return nullptr;
    if (want_pipe && !CreatePipe(&rd, &wr, &sa, 0)) return nullptr;
    // The read end is ours alone. Left inheritable, the child would hold a copy
    // and the pipe would never report EOF even after the child exited.
    if (want_pipe) SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);
    // The same for stdin, the other way round: the write end is ours alone.
    HANDLE in_rd = nullptr, in_wr = nullptr;
    if (feed && !CreatePipe(&in_rd, &in_wr, &sa, 0)) {
        if (rd) CloseHandle(rd);
        if (wr) CloseHandle(wr);
        return nullptr;
    }
    if (feed) SetHandleInformation(in_wr, HANDLE_FLAG_INHERIT, 0);

    // STARTF_USESTDHANDLES requires all three to be valid. Under a scheduled
    // task, and under quicksilver, there is no console, so GetStdHandle can
    // hand back NULL -- open the NUL device instead of trusting it.
    HANDLE nul = CreateFileA("NUL", GENERIC_READ | GENERIC_WRITE,
                             FILE_SHARE_READ | FILE_SHARE_WRITE, &sa,
                             OPEN_EXISTING, 0, nullptr);

    // job_ok, not `job != nullptr`: a handle we hold but never configured or
    // never assigned the process to kills NOTHING when we terminate it, and the
    // caller would go on believing it had reaped somebody. Every step has to
    // succeed before the handle means containment.
    HANDLE job = (inject == SpawnFault::kContainment) ? nullptr : CreateJobObjectW(nullptr, nullptr);
    bool job_ok = false;
    if (job) {
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION jeli{};
        jeli.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        job_ok = SetInformationJobObject(job, JobObjectExtendedLimitInformation, &jeli, sizeof(jeli)) != 0;
    }

    STARTUPINFOEXW si{};
    si.StartupInfo.cb = sizeof(si);
    si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    si.StartupInfo.hStdOutput = want_pipe ? wr : nul;
    si.StartupInfo.hStdError = (nul != INVALID_HANDLE_VALUE) ? nul : si.StartupInfo.hStdOutput;
    si.StartupInfo.hStdInput = feed ? in_rd : (nul != INVALID_HANDLE_VALUE) ? nul : nullptr;

    // Spawn may run on several worker threads at once. bInheritHandles alone
    // would let this child inherit every other in-flight child's pipe. Limit
    // inheritance to the handles named as this child's standard streams.
    std::vector<HANDLE> inherited_handles;
    if (want_pipe) inherited_handles.push_back(wr);
    if (feed) inherited_handles.push_back(in_rd);
    if (nul != INVALID_HANDLE_VALUE) inherited_handles.push_back(nul);
    SIZE_T attribute_bytes = 0;
    InitializeProcThreadAttributeList(nullptr, 1, 0, &attribute_bytes);
    std::vector<unsigned char> attribute_storage(attribute_bytes);
    si.lpAttributeList = attribute_bytes
        ? reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(attribute_storage.data())
        : nullptr;
    bool attribute_ok = si.lpAttributeList &&
        InitializeProcThreadAttributeList(si.lpAttributeList, 1, 0, &attribute_bytes) != 0;
    if (attribute_ok) {
        attribute_ok = !inherited_handles.empty() &&
            UpdateProcThreadAttribute(si.lpAttributeList, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                                      inherited_handles.data(),
                                      inherited_handles.size() * sizeof(inherited_handles[0]),
                                      nullptr, nullptr) != 0;
    }

    // CreateProcess writes to this buffer, so it cannot be the string's storage.
    std::wstring wide_cmdline = Utf8ToUtf16(cmdline);
    std::vector<wchar_t> cmdbuf(wide_cmdline.begin(), wide_cmdline.end());
    cmdbuf.push_back(L'\0');

    PROCESS_INFORMATION pi{};
    // lpApplicationName stays null so that CreateProcess resolves the name
    // against PATH and appends .exe, as the shell used to. The command line's
    // first token is quoted by WindowsCommandLine, which is what keeps that
    // resolution from guessing where a path with a space ends.
    //
    // CREATE_SUSPENDED so the process is in the job BEFORE it can run and spawn
    // anything of its own; otherwise a fast child escapes the job and survives
    // the kill. CREATE_NO_WINDOW keeps a console from flashing over the GUI.
    const BOOL spawned = (inject == SpawnFault::kSpawn || !attribute_ok) ? FALSE
                       : CreateProcessW(nullptr, cmdbuf.data(), nullptr, nullptr, TRUE,
                                        CREATE_SUSPENDED | CREATE_NO_WINDOW | EXTENDED_STARTUPINFO_PRESENT,
                                        nullptr, nullptr, &si.StartupInfo, &pi);
    if (si.lpAttributeList) DeleteProcThreadAttributeList(si.lpAttributeList);
    if (want_pipe) CloseHandle(wr);  // parent must drop its write end or the pipe never sees EOF
    if (feed) CloseHandle(in_rd);    // and its copy of the child's stdin, or a writer never sees the child go
    if (!spawned) {
        if (nul != INVALID_HANDLE_VALUE) CloseHandle(nul);
        if (job) CloseHandle(job);
        if (rd) CloseHandle(rd);
        if (in_wr) CloseHandle(in_wr);
        return nullptr;
    }
    if (job_ok) job_ok = AssignProcessToJobObject(job, pi.hProcess) != 0;
    // FAIL CLOSED. Without the job object the only kill available is against
    // this one process handle, which reaches the child but nothing the child
    // started. Degrading to that weaker kill would let a cancel report a clean
    // stop over a process still running with the card held.
    //
    // This is the one moment where refusing costs nothing: CREATE_SUSPENDED
    // means the process has not executed a single instruction, so there is
    // nothing to orphan yet.
    if (!job_ok) {
        TerminateProcess(pi.hProcess, 1);
        WaitForSingleObject(pi.hProcess, 5000);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        if (nul != INVALID_HANDLE_VALUE) CloseHandle(nul);
        if (job) CloseHandle(job);
        if (rd) CloseHandle(rd);
        if (in_wr) CloseHandle(in_wr);
        return nullptr;
    }
    if (ResumeThread(pi.hThread) == static_cast<DWORD>(-1)) {
        TerminateJobObject(job, 1);
        WaitForSingleObject(pi.hProcess, 5000);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        if (nul != INVALID_HANDLE_VALUE) CloseHandle(nul);
        CloseHandle(job);
        if (rd) CloseHandle(rd);
        if (in_wr) CloseHandle(in_wr);
        return nullptr;
    }

    auto impl = std::make_unique<Impl>();
    impl->job = job;
    impl->process = pi.hProcess;
    impl->thread = pi.hThread;
    impl->stdout_rd = rd;
    impl->nul = nul;
    if (feed) {
        try {
            impl->stdin_writer = std::thread(FeedStdin, in_wr, std::move(stdin_data));
        } catch (const std::system_error&) {
            // No writer, so the child would wait for input that never comes.
            // The handle's destructor kills the job and closes every handle.
            CloseHandle(in_wr);
            ContainedChild discarded{std::move(impl)};
            return nullptr;
        }
    }
    return std::unique_ptr<ContainedChild>(new ContainedChild(std::move(impl)));
}

ContainedChild::ReadStatus ContainedChild::ReadStdout(char* buf, size_t buflen, int timeout_ms, size_t& got)
{
    got = 0;
    if (!m_impl->stdout_rd) return ReadStatus::kClosed;
    // Poll finely and account coarsely: the caller's timeout is its silence
    // budget, and a 10 ms poll costs nothing while keeping the answer prompt.
    constexpr int kPollSliceMs = 10;
    int waited = 0;
    for (;;) {
        DWORD avail = 0;
        if (!PeekNamedPipe(m_impl->stdout_rd, nullptr, 0, nullptr, &avail, nullptr)) return ReadStatus::kClosed;
        if (avail > 0) {
            const DWORD want = avail > buflen ? static_cast<DWORD>(buflen) : avail;
            DWORD n = 0;
            if (!ReadFile(m_impl->stdout_rd, buf, want, &n, nullptr) || n == 0) return ReadStatus::kClosed;
            got = n;
            return ReadStatus::kData;
        }
        // Nothing buffered. If the process is also gone, that is a true EOF;
        // anything it wrote is already in the pipe and would show as avail > 0.
        if (WaitForSingleObject(m_impl->process, 0) == WAIT_OBJECT_0) {
            if (!PeekNamedPipe(m_impl->stdout_rd, nullptr, 0, nullptr, &avail, nullptr) || avail == 0) {
                return ReadStatus::kClosed;
            }
            continue; // Drain bytes written between the first peek and the exit check.
        }
        if (waited >= timeout_ms) return ReadStatus::kTimeout;
        const int slice = std::min(kPollSliceMs, timeout_ms - waited);
        Sleep(static_cast<DWORD>(slice));
        waited += slice;
    }
}

bool ContainedChild::Exited()
{
    if (m_impl->exited) return true;
    if (WaitForSingleObject(m_impl->process, 0) != WAIT_OBJECT_0) return false;
    DWORD code = 1;
    GetExitCodeProcess(m_impl->process, &code);
    m_impl->exited = true;
    m_impl->exit_code = static_cast<int>(code);
    return true;
}

void ContainedChild::KillGroup()
{
    if (m_impl->job) TerminateJobObject(m_impl->job, 1);
}

int ContainedChild::Wait()
{
    if (m_impl->exited) return m_impl->exit_code;
    WaitForSingleObject(m_impl->process, INFINITE);
    DWORD code = 1;
    GetExitCodeProcess(m_impl->process, &code);
    m_impl->exited = true;
    m_impl->exit_code = static_cast<int>(code);
    return m_impl->exit_code;
}

ContainedChild::~ContainedChild()
{
    if (!m_impl->exited) {
        KillGroup();
        Wait();
    }
    if (m_impl->stdin_writer.joinable()) {
        // The leader may have exited on its own while something it started
        // still holds the stdin pipe; the kill is what ends the writer's wait.
        KillGroup();
        m_impl->stdin_writer.join();
    }
    if (m_impl->stdout_rd) CloseHandle(m_impl->stdout_rd);
    if (m_impl->thread) CloseHandle(m_impl->thread);
    if (m_impl->process) CloseHandle(m_impl->process);
    if (m_impl->nul != INVALID_HANDLE_VALUE) CloseHandle(m_impl->nul);
    if (m_impl->job) CloseHandle(m_impl->job);  // KILL_ON_JOB_CLOSE reaps anything still standing
}

} // namespace util

#endif

// Defined here, below both platform sections, and not up in the platform-neutral half:
// the parameter is a unique_ptr<Impl> by value, so its destructor is instantiated at the
// point of definition, and that needs Impl to be complete. GCC and MSVC happen to defer
// that instantiation to the end of the translation unit and so accept the definition
// where Impl is still only forward-declared; clang instantiates it eagerly and rejects it
// (`invalid application of sizeof to an incomplete type`). Keep this after the #endif.
namespace util {

ContainedChild::ContainedChild(std::unique_ptr<Impl> impl) : m_impl(std::move(impl)) {}

} // namespace util
