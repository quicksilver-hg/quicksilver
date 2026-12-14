// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <qt/test/introtests.h>

#include <qt/guiconstants.h>
#include <qt/guiutil.h>
#include <qt/intro.h>
#include <qt/vaultframe.h>

#include <chainparams.h>
#include <chainparamsbase.h>
#include <common/args.h>
#include <kernel/chainparams.h>
#include <univalue.h>
#include <util/chaintype.h>
#include <util/fs.h>

#include <fstream>
#include <functional>
#include <optional>

#include <QApplication>
#include <QCheckBox>
#include <QDialogButtonBox>
#include <QPushButton>
#include <QDir>
#include <QLineEdit>
#include <QRadioButton>
#include <QElapsedTimer>
#include <QFile>
#include <QLabel>
#include <QMessageBox>
#include <QRegularExpression>
#include <QSettings>
#include <QSpinBox>
#include <QString>
#include <QTemporaryDir>
#include <QTimer>

#ifndef WIN32
#include <sys/stat.h>
#include <unistd.h>
#endif

//! The first-run walk found both of these live on the first screen of a clean install.
//!
//! F-720 (owner-signed 2026-11-30): the explanation that carried these (A9) is replaced by
//! the one storage sentence S1, so the checks now read that sentence. Its figure is the
//! first-year growth, in place of A9's "estimated at up to about 1 GB a year".
void IntroTests::explanationLeavesNoPlaceholderAndNoInheritedYear()
{
    Intro intro(nullptr, /*blockchain_size_gb=*/1, /*chain_state_size_gb=*/1);
    QLabel* explanation = intro.findChild<QLabel*>(QStringLiteral("sizeWarningLabel"));
    QVERIFY(explanation);
    const QString text = explanation->text();

    // Quicksilver has never launched, so no year can be claimed for its first transfers.
    // The inherited string named 2009, a year belonging to the chain this one forked from.
    QVERIFY(!text.contains(QStringLiteral("2009")));

    // Every placeholder must be consumed. QString::arg leaves unmatched markers in place, so
    // an argument list that falls out of step with the .ui string shows the user a raw "%3".
    QVERIFY(!text.contains(QRegularExpression(QStringLiteral("%[0-9]"))));

    // The figure that is claimed has to be the one passed in, presented as an estimate
    // (F-601, owner 2026-11-12).
    QVERIFY(text.contains(QStringLiteral("about 2 GB in the first year (1 GB of block data and 1 GB of chain state), growing after that.")));
}

//! First-run walk: the first screen still described the initial block download of the
//! chain this one forked from.
//!
//! The sentences around the figures were inherited, and they promised a download of
//! history that did not exist on launch day. The replacement has to stay true once the
//! chain has history, which it now does (F-601 dropped "This chain begins at height 0").
//!
//! F-720 (owner-signed 2026-11-30): S1 replaces A3-A6 and A9, and A10 (the hardware
//! warning) is dropped, so these checks read S1 in sizeWarningLabel. Three assertions
//! changed because the signed wording replaced their text: the growth figure is now
//! "in the first year" (S1 says so deliberately: it is what makes the 1 + 1 figures
//! true as written), the A10 hardware-warning label no longer exists, and the storage
//! sentence opens "If you enable Consensus" in place of A4's "When Consensus is running".
void IntroTests::explanationDoesNotPromiseADownloadOfHistoryThatMayNotExist()
{
    Intro intro(nullptr, /*blockchain_size_gb=*/1, /*chain_state_size_gb=*/1);

    QLabel* first_label = intro.findChild<QLabel*>(QStringLiteral("sizeWarningLabel"));
    QVERIFY(first_label);
    const QString first = first_label->text();
    // The figure is an estimate of what the chain grows by, not the weight of a download
    // waiting to happen, and the launch-day framing is gone.
    QVERIFY(first.contains(QStringLiteral("about 2 GB in the first year")));
    QVERIFY(first.contains(QStringLiteral("growing after that")));
    QVERIFY(!first.contains(QStringLiteral("height 0")));
    QVERIFY(!first.contains(QStringLiteral("download and process the full block chain")));
    // G12: clicking OK does not start a node. The desktop shows the main window with
    // consensus Optional and not running, and nothing downloads or validates until the
    // separate opt-in -- so this screen must not describe OK as the moment it begins.
    QVERIFY(!first.contains(QStringLiteral("When you click OK")));
    QVERIFY(!first.contains(QStringLiteral("downloading and validating")));
    // It still has to say what the storage figure is for, or the consent is meaningless.
    QVERIFY(first.contains(QStringLiteral("Consensus")));
    QVERIFY(!first.contains(QRegularExpression(QStringLiteral("%[0-9]"))));

    // A10, the inherited hardware warning, is dropped with the rest of the old text.
    QVERIFY(!intro.findChild<QLabel*>(QStringLiteral("lblExplanation2")));
    QVERIFY(!first.contains(QStringLiteral("initial synchronisation")));

    // The pruning texts below describe the ticked box. Since F-705 the box starts unticked
    // (a new desktop keeps the full chain), so tick it first; the texts are unchanged.
    QCheckBox* intro_prune = intro.findChild<QCheckBox*>(QStringLiteral("prune"));
    QVERIFY(intro_prune);
    intro_prune->setChecked(true);
    QLabel* pruning = intro.findChild<QLabel*>(QStringLiteral("lblExplanation3"));
    QVERIFY(pruning);
    const QString pruning_text = pruning->text();
    // F-113 asked that the retained split be spelled out. F-601 (owner, 2026-11-12):
    // at 1 / 1 the default limit (4 GB since the owner's 2026-11-22 ruling, 3 GB under F-703) is larger than a year of block data, so the total
    // is the smaller of the two plus the chain state, and the old "processed volume"
    // sentence is no longer true.
    QCOMPARE(pruning_text, QStringLiteral("With the 4 GB limit, the oldest blocks are deleted after validation once block data passes 4 GB. Expect about 2 GB on disk in all, including an estimated 1 GB of chain state."));
    QVERIFY(!pruning_text.contains(QRegularExpression(QStringLiteral("%[0-9]"))));

    // The storage panel carried the same promise in shorter form.
    QLabel* size_warning = intro.findChild<QLabel*>(QStringLiteral("sizeWarningLabel"));
    QVERIFY(size_warning);
    QVERIFY(!size_warning->text().contains(QStringLiteral("will download and store")));
    QVERIFY(size_warning->text().contains(QStringLiteral("If you enable Consensus")));

    // A limit below a year of block data: the limit plus the chain state.
    Intro larger(nullptr, /*blockchain_size_gb=*/5, /*chain_state_size_gb=*/1);
    QCheckBox* larger_prune = larger.findChild<QCheckBox*>(QStringLiteral("prune"));
    QVERIFY(larger_prune);
    larger_prune->setChecked(true);
    QCOMPARE(larger.findChild<QLabel*>(QStringLiteral("lblExplanation3"))->text(),
             QStringLiteral("With the 4 GB limit, the oldest blocks are deleted after validation once block data passes 4 GB. Expect about 5 GB on disk in all, including an estimated 1 GB of chain state."));
    // The storage sentence keeps the first-year figure of the full chain; A5's pruned
    // variant is gone with A5 (S1), and the line above gives the capped total.
    QVERIFY(larger.findChild<QLabel*>(QStringLiteral("sizeWarningLabel"))->text().contains(QStringLiteral("about 6 GB in the first year (5 GB of block data and 1 GB of chain state)")));
}

void IntroTests::pruneSuffixReadsGrammaticallyWithNoCatalogue()
{
    Intro intro(nullptr, /*blockchain_size_gb=*/1, /*chain_state_size_gb=*/1);
    QLabel* suffix = intro.findChild<QLabel*>(QStringLiteral("lblPruneSuffix"));
    QVERIFY(suffix);
    const QString text = suffix->text();

    // No translator is installed here, and none is installed for a user whose locale has no
    // catalogue. Qt's "%n day(s)" idiom renders the literal "(s)" in that case.
    QVERIFY(!text.contains(QStringLiteral("(s)")));
    QVERIFY(!text.contains(QStringLiteral("%n")));
    QVERIFY(text.contains(QStringLiteral("day")));

    // F-601 B5a (owner, 2026-11-12): the reach is derived from the ruled figure, the
    // limit divided by a year of block data: 4 GB / 1 GB a year = 1460 days (1095 at the
    // 3 GB default of F-703, 730 at the 2 GB default before it; 4 GB since the owner's
    // 2026-11-22 ruling). It used to
    // come from a fixed full-traffic block size and read "5 days".
    QCOMPARE(text, QStringLiteral("(sufficient to restore backups 1460 days old)"));
}

//! First-run walk. The free-space line sits directly under the data-directory chooser on
//! the same first screen, and it carried three more numerus strings. Its counts are
//! whole gigabytes, so a count of one is reachable in all three -- and was rendering
//! "1 GB(s)".
//!
//! FreespaceChecker::ST_OK is 0; the enum is defined inside intro.cpp and is not
//! nameable from here. freeSpaceStatusCodesAreOkThenError pins the value through
//! the dialog's own behaviour.
void IntroTests::freeSpaceLabelReadsGrammaticallyWithNoCatalogue()
{
    constexpr int ST_OK{0};
    Intro intro(nullptr, /*blockchain_size_gb=*/128, /*chain_state_size_gb=*/26);
    QLabel* free_space = intro.findChild<QLabel*>(QStringLiteral("freeSpace"));
    QVERIFY(free_space);
    QCheckBox* prune = intro.findChild<QCheckBox*>(QStringLiteral("prune"));
    QVERIFY(prune);

    // Keeping the whole chain makes the requirement the two sizes passed in, 154 GB,
    // which is deterministic -- the pruned requirement follows a spin box default.
    prune->setChecked(false);

    // Plenty of room: the requirement is not mentioned at all.
    intro.setStatus(ST_OK, QString(), 500 * GB_BYTES);
    QCOMPARE(free_space->text(), QStringLiteral("500 GB of space available."));

    // Not enough room.
    intro.setStatus(ST_OK, QString(), 10 * GB_BYTES);
    QCOMPARE(free_space->text(), QStringLiteral("10 GB of space available (of 154 GB needed)."));

    // Enough, but within 10 GB of the requirement.
    intro.setStatus(ST_OK, QString(), 160 * GB_BYTES);
    QCOMPARE(free_space->text(),
             QStringLiteral("160 GB of space available (154 GB needed for full chain)."));

    // A single available gigabyte: the count the numerus idiom existed to inflect.
    intro.setStatus(ST_OK, QString(), 1 * GB_BYTES);
    QCOMPARE(free_space->text(), QStringLiteral("1 GB of space available (of 154 GB needed)."));

    // And a single *required* gigabyte, which reaches the singular in the other two
    // strings. A 1 GB chain with no chain state is not a real configuration, but the
    // string it produces is the one a user with a small prune target reads.
    Intro tiny(nullptr, /*blockchain_size_gb=*/1, /*chain_state_size_gb=*/0);
    QLabel* tiny_free_space = tiny.findChild<QLabel*>(QStringLiteral("freeSpace"));
    QVERIFY(tiny_free_space);
    QCheckBox* tiny_prune = tiny.findChild<QCheckBox*>(QStringLiteral("prune"));
    QVERIFY(tiny_prune);
    tiny_prune->setChecked(false);

    tiny.setStatus(ST_OK, QString(), 0);
    QCOMPARE(tiny_free_space->text(), QStringLiteral("0 GB of space available (of 1 GB needed)."));

    tiny.setStatus(ST_OK, QString(), 5 * GB_BYTES);
    QCOMPARE(tiny_free_space->text(),
             QStringLiteral("5 GB of space available (1 GB needed for full chain)."));

    // Whatever the branch, no unresolved numerus form and no unconsumed placeholder.
    for (const QString& text : {free_space->text(), tiny_free_space->text()}) {
        QVERIFY2(!text.contains(QStringLiteral("(s)")), qPrintable(text));
        QVERIFY2(!text.contains(QStringLiteral("%n")), qPrintable(text));
        QVERIFY2(!text.contains(QRegularExpression(QStringLiteral("%[0-9]"))), qPrintable(text));
    }
}

//! S0292-C-03: the checker's status values are private to intro.cpp, so the tests
//! pass them as numbers. Pin what each number does through what the dialog shows:
//! 0 is the OK path (message as given, free space shown, OK enabled), 1 the error
//! path (message marked as an error, free space cleared, OK disabled). A reordered
//! enum fails here rather than silently turning the free-space test into an error
//! case.
void IntroTests::freeSpaceStatusCodesAreOkThenError()
{
    constexpr int ST_OK{0};
    constexpr int ST_ERROR{1};
    Intro intro(nullptr, /*blockchain_size_gb=*/128, /*chain_state_size_gb=*/26);
    QLabel* free_space = intro.findChild<QLabel*>(QStringLiteral("freeSpace"));
    QLabel* error_message = intro.findChild<QLabel*>(QStringLiteral("errorMessage"));
    QDialogButtonBox* buttons = intro.findChild<QDialogButtonBox*>(QStringLiteral("buttonBox"));
    QVERIFY(free_space);
    QVERIFY(error_message);
    QVERIFY(buttons);
    QPushButton* ok = buttons->button(QDialogButtonBox::Ok);
    QVERIFY(ok);
    QCheckBox* prune = intro.findChild<QCheckBox*>(QStringLiteral("prune"));
    QVERIFY(prune);
    prune->setChecked(false);

    intro.setStatus(ST_ERROR, QStringLiteral("cannot create"), 500 * GB_BYTES);
    QCOMPARE(error_message->text(), QStringLiteral("Error: cannot create"));
    QCOMPARE(free_space->text(), QString());
    QVERIFY(!ok->isEnabled());

    intro.setStatus(ST_OK, QStringLiteral("will be created"), 500 * GB_BYTES);
    QCOMPARE(error_message->text(), QStringLiteral("will be created"));
    QCOMPARE(free_space->text(), QStringLiteral("500 GB of space available."));
    QVERIFY(ok->isEnabled());
}

//! F-123. The dialog is the desktop's first-run experience, not a data directory picker,
//! so its trigger has to be "has this desktop ever been set up", not "does some directory
//! exist". The old condition lost the welcome screen, the storage figures, the data
//! directory choice and -- because no prune setting is then written at all -- the storage
//! choice that doc/design/chain-storage.md section 3 requires an operator to be shown,
//! silently leaving them archival without having seen what that costs. It reproduced on the documented path: getting-started.md
//! leads with quicksilver-daemon, which creates the directory.
void IntroTests::datadirExistenceIsNotTheFirstRunQuestion()
{
    // The defect, stated exactly: a directory is there, this desktop has never been set up.
    QVERIFY(Intro::IsNeeded(/*desktop_configured=*/false, /*datadir_exists=*/true));

    // A desktop that has been through the dialog is not asked again...
    QVERIFY(!Intro::IsNeeded(/*desktop_configured=*/true, /*datadir_exists=*/true));
    // ...unless the directory it was pointed at has gone, which is the case upstream's
    // condition existed to catch and which must keep working.
    QVERIFY(Intro::IsNeeded(/*desktop_configured=*/true, /*datadir_exists=*/false));
    QVERIFY(Intro::IsNeeded(/*desktop_configured=*/false, /*datadir_exists=*/false));
}

//! Chain data is what makes a data directory's storage policy settled. Vault and settings
//! files are not chain data: an operator with no history has nothing to lose by choosing.
void IntroTests::chainDataIsFoundUnderTheNetworkSubdirectoryOnly()
{
    QTemporaryDir temp;
    QVERIFY(temp.isValid());
    const fs::path root{GUIUtil::QStringToPath(temp.path())};

    // A path that is not there at all, and the empty path a dialog holds before a
    // directory is chosen -- which must not be probed relative to the working directory.
    QVERIFY(!Intro::DataDirHasChainData(root / "absent", ""));
    QVERIFY(!Intro::DataDirHasChainData(fs::path{}, ""));

    // An empty directory is a first run.
    const fs::path empty{root / "empty"};
    QVERIFY(fs::create_directories(empty));
    QVERIFY(!Intro::DataDirHasChainData(empty, ""));

    // The shape a walk subject was found in: a settings file carrying only the generated
    // warning key, and an empty vaults directory. Still a first run.
    const fs::path no_chain{root / "no-chain"};
    QVERIFY(fs::create_directories(no_chain / "vaults"));
    { std::ofstream settings{no_chain / "settings.json"}; settings << "{}"; }
    QVERIFY(!Intro::DataDirHasChainData(no_chain, ""));

    // Either half of an initialised chain settles the question. A node creates both
    // before it has fetched anything, so this fires for the daemon-first operator whose
    // node has run for one minute as well as for one carrying a year of history.
    const fs::path blocks_only{root / "blocks-only"};
    QVERIFY(fs::create_directories(blocks_only / "blocks"));
    QVERIFY(Intro::DataDirHasChainData(blocks_only, ""));

    const fs::path chainstate_only{root / "chainstate-only"};
    QVERIFY(fs::create_directories(chainstate_only / "chainstate"));
    QVERIFY(Intro::DataDirHasChainData(chainstate_only, ""));

    // Networks other than main keep their chain in a subdirectory, and the two must not
    // be confused in either direction: a publictest chain does not settle main's policy,
    // and main's chain does not settle publictest's.
    const fs::path net{root / "net"};
    QVERIFY(fs::create_directories(net / "publictest" / "blocks"));
    QVERIFY(Intro::DataDirHasChainData(net, "publictest"));
    QVERIFY(!Intro::DataDirHasChainData(net, ""));
    QVERIFY(!Intro::DataDirHasChainData(blocks_only, "publictest"));
}

//! The counterpart decision to F-123's trigger: once the dialog is shown to an operator
//! who already has a chain, it must not offer to change that chain's storage. Both
//! defaults are harmful there -- checked prunes history they already paid for, unchecked
//! leaves an already-pruned node unable to start without -reindex -- so no setting is
//! written at all and the dialog says so.
void IntroTests::pruneChoiceIsWithheldFromADataDirThatAlreadyHoldsAChain()
{
    QTemporaryDir temp;
    QVERIFY(temp.isValid());
    const fs::path root{GUIUtil::QStringToPath(temp.path())};
    const fs::path fresh{root / "fresh"};
    const fs::path with_chain{root / "with-chain"};
    QVERIFY(fs::create_directories(fresh));
    QVERIFY(fs::create_directories(with_chain / "blocks"));

    Intro intro(nullptr, /*blockchain_size_gb=*/128, /*chain_state_size_gb=*/26);
    QCheckBox* prune = intro.findChild<QCheckBox*>(QStringLiteral("prune"));
    QSpinBox* prune_gb = intro.findChild<QSpinBox*>(QStringLiteral("pruneGB"));
    QLabel* prune_suffix = intro.findChild<QLabel*>(QStringLiteral("lblPruneSuffix"));
    QLabel* existing_chain = intro.findChild<QLabel*>(QStringLiteral("lblExistingChain"));
    QVERIFY(prune);
    QVERIFY(prune_gb);
    QVERIFY(prune_suffix);
    QVERIFY(existing_chain);
    const auto* buttons = intro.findChild<QDialogButtonBox*>(QStringLiteral("buttonBox"));
    QVERIFY(buttons);
    const auto* ok = buttons->button(QDialogButtonBox::Ok);
    QVERIFY(ok);

    // A directory with no chain in it: the choice is offered, and it starts at the default
    // chain-storage.md section 3 settles. F-705 (owner, 2026-11-21) reversed that default:
    // a new desktop keeps the full chain, so the box starts unticked and the dialog writes
    // an explicit "no pruning" (0) rather than leaving the setting unwritten.
    intro.setDataDirectory(GUIUtil::PathToQString(fresh));
    QTRY_VERIFY(ok->isEnabled());
    QVERIFY(!prune->isHidden());
    QVERIFY(!prune_gb->isHidden());
    QVERIFY(!prune_suffix->isHidden());
    QVERIFY(existing_chain->isHidden());
    QVERIFY(!prune->isChecked());
    QVERIFY(intro.getPruneMiB().has_value());
    QCOMPARE(*intro.getPruneMiB(), int64_t{0});
    // Pruning stays one tick away, at the default target: 4 GB = 4e9 bytes = 3814 MiB (owner,
    // 2026-11-22; it was 3 GB = 2861 MiB under F-703, below the 2,956 MiB floor).
    prune->setChecked(true);
    QCOMPARE(*intro.getPruneMiB(), int64_t{3814});
    prune->setChecked(false);

    // Point it at a directory that already holds a chain: the control goes away and
    // nothing is returned to write.
    intro.setDataDirectory(GUIUtil::PathToQString(with_chain));
    QTRY_VERIFY(ok->isEnabled());
    QVERIFY(prune->isHidden());
    QVERIFY(prune_gb->isHidden());
    QVERIFY(prune_suffix->isHidden());
    QVERIFY(!existing_chain->isHidden());
    QVERIFY(!intro.getPruneMiB().has_value());

    // The disclosure has to name what is happening, and carry no unconsumed placeholder.
    const QString text = existing_chain->text();
    QVERIFY(!text.isEmpty());
    QVERIFY(text.contains(QStringLiteral("already holds a chain")));
    QVERIFY(!text.contains(QRegularExpression(QStringLiteral("%[0-9]"))));

    // And back again, so the withholding tracks the selection rather than latching.
    intro.setDataDirectory(GUIUtil::PathToQString(fresh));
    QTRY_VERIFY(ok->isEnabled());
    QVERIFY(!prune->isHidden());
    QVERIFY(existing_chain->isHidden());
    QVERIFY(intro.getPruneMiB().has_value());
}

void IntroTests::pruneChoiceWaitsForTheLatestDirectoryCheck()
{
    QTemporaryDir temp;
    QVERIFY(temp.isValid());
    const fs::path root{GUIUtil::QStringToPath(temp.path())};
    QVERIFY(fs::create_directories(root / "existing" / "blocks"));

    Intro intro(nullptr, 128, 26);
    const auto* prune = intro.findChild<QCheckBox*>(QStringLiteral("prune"));
    const auto* size = intro.findChild<QSpinBox*>(QStringLiteral("pruneGB"));
    const auto* buttons = intro.findChild<QDialogButtonBox*>(QStringLiteral("buttonBox"));
    QVERIFY(prune && size && buttons);
    const auto* ok = buttons->button(QDialogButtonBox::Ok);
    QVERIFY(ok);

    intro.setDataDirectory(GUIUtil::PathToQString(root / "existing"));
    intro.setDataDirectory(GUIUtil::PathToQString(root / "fresh"));
    QVERIFY(prune->isHidden());
    QVERIFY(size->isHidden());
    QVERIFY(!ok->isEnabled());
    QTRY_VERIFY(ok->isEnabled());
    QVERIFY(!prune->isHidden());
    QVERIFY(!size->isHidden());
}

void IntroTests::vaultFolderFailureDoesNotRejectNewDataDirectory()
{
#ifdef WIN32
    QSKIP("Requires POSIX directory permissions.");
#else
    if (geteuid() == 0) QSKIP("Requires a user subject to directory permissions.");
    QTemporaryDir temp;
    QVERIFY(temp.isValid());
    const fs::path fresh = GUIUtil::QStringToPath(temp.path()) / "fresh";

    QSettings settings;
    const QVariant saved = settings.value("strDataDir");
    const QVariant saved_reset = settings.value("fReset");
    settings.setValue("strDataDir", GUIUtil::PathToQString(fresh));
    settings.sync();
    const auto saved_datadir = gArgs.GetArg("-datadir");
    gArgs.ForceSetArg("-datadir", "");
    const ChainType saved_chain = Params().GetChainType();

    bool saw_error{false};
    bool timed_out{false};
    std::optional<mode_t> saved_umask;
    QTimer driver;
    QElapsedTimer deadline;
    deadline.start();
    connect(&driver, &QTimer::timeout, [&] {
        QWidget* modal = QApplication::activeModalWidget();
        if (auto* error = qobject_cast<QMessageBox*>(modal)) {
            saw_error = true;
            error->accept();
        } else if (auto* intro = qobject_cast<Intro*>(modal)) {
            timed_out = deadline.hasExpired(5000);
            auto* buttons = intro->findChild<QDialogButtonBox*>(QStringLiteral("buttonBox"));
            auto* ok = buttons ? buttons->button(QDialogButtonBox::Ok) : nullptr;
            if (saw_error || timed_out) {
                intro->reject();
            } else if (ok && ok->isEnabled() && !saved_umask) {
                // Creating fresh succeeds in the writable temporary parent. Its
                // permissions prohibit creating fresh/vaults on the next line.
                saved_umask = umask(0222);
                ok->click();
            }
        }
    });
    driver.start(10);
    bool shown{false};
    std::optional<int64_t> prune;
    std::optional<bool> consensus_choice;
    const bool accepted = Intro::showIfNeeded(shown, prune, consensus_choice);
    driver.stop();
    if (saved_umask) umask(*saved_umask);
    SelectParams(saved_chain);
    if (saved_datadir) gArgs.ForceSetArg("-datadir", *saved_datadir);
    else gArgs.LockSettings([](common::Settings& s) { s.forced_settings.erase("datadir"); });
    if (saved.isValid()) settings.setValue("strDataDir", saved);
    else settings.remove("strDataDir");
    if (saved_reset.isValid()) settings.setValue("fReset", saved_reset);
    else settings.remove("fReset");

    const bool created = fs::is_directory(fresh);
    const bool vaults_created = fs::is_directory(fresh / "vaults");
    if (created) fs::permissions(fresh, fs::perms::owner_write, fs::perm_options::add);
    QVERIFY(shown);
    QVERIFY(!timed_out);
    QVERIFY(saved_umask.has_value());
    QVERIFY(created);
    QVERIFY(!vaults_created);
    QVERIFY(!saw_error);
    QVERIFY(accepted);
#endif
}

//! S0225-C-01: the caution line said "needed for full chain" whatever the box said. With
//! pruning on, the requirement is the prune target plus the chain state, not the chain.
void IntroTests::freeSpaceCautionNamesTheFullChainOnlyWhenThatIsTheRequirement()
{
    constexpr int ST_OK{0};
    Intro intro(nullptr, /*blockchain_size_gb=*/128, /*chain_state_size_gb=*/26);
    QLabel* free_space = intro.findChild<QLabel*>(QStringLiteral("freeSpace"));
    QCheckBox* prune = intro.findChild<QCheckBox*>(QStringLiteral("prune"));
    QVERIFY(free_space);
    QVERIFY(prune);

    // Pruned at the 4 GB default target: 4 + 26 = 30 GB, within 10 GB of 35.
    prune->setChecked(true);
    intro.setStatus(ST_OK, QString(), 35 * GB_BYTES);
    QCOMPARE(free_space->text(), QStringLiteral("35 GB of space available (30 GB needed)."));
    intro.setStatus(ST_OK, QString(), 10 * GB_BYTES);
    QCOMPARE(free_space->text(), QStringLiteral("10 GB of space available (of 30 GB needed)."));

    // Unticking makes it the full chain again, and the line says so.
    prune->setChecked(false);
    intro.setStatus(ST_OK, QString(), 160 * GB_BYTES);
    QCOMPARE(free_space->text(), QStringLiteral("160 GB of space available (154 GB needed for full chain)."));

    // A pruned target cannot go below the block-file floor (MIN_DISK_SPACE_FOR_BLOCK_FILES,
    // 2,956 MiB, shown as 4 GB): 1 is raised to it, and the line counts the raised target.
    Intro tiny(nullptr, /*blockchain_size_gb=*/5, /*chain_state_size_gb=*/0);
    QCheckBox* tiny_prune = tiny.findChild<QCheckBox*>(QStringLiteral("prune"));
    QSpinBox* tiny_target = tiny.findChild<QSpinBox*>(QStringLiteral("pruneGB"));
    QVERIFY(tiny_prune);
    QVERIFY(tiny_target);
    tiny_prune->setChecked(true);
    tiny_target->setValue(1);
    QCOMPARE(tiny_target->value(), 4);
    tiny.setStatus(ST_OK, QString(), 5 * GB_BYTES);
    QCOMPARE(tiny.findChild<QLabel*>(QStringLiteral("freeSpace"))->text(),
             QStringLiteral("5 GB of space available (4 GB needed)."));

    // The singular, now reachable only unpruned: a 1 GB full chain and no chain state.
    Intro one(nullptr, /*blockchain_size_gb=*/1, /*chain_state_size_gb=*/0);
    QCheckBox* one_prune = one.findChild<QCheckBox*>(QStringLiteral("prune"));
    QVERIFY(one_prune);
    one_prune->setChecked(false);
    one.setStatus(ST_OK, QString(), 5 * GB_BYTES);
    QCOMPARE(one.findChild<QLabel*>(QStringLiteral("freeSpace"))->text(),
             QStringLiteral("5 GB of space available (1 GB needed for full chain)."));
}

//! S0225-C-03 and S0225-COORD-01: the throwing fs::exists / fs::is_directory raise for a
//! path under a directory the user may not search. The free-space check ran one outside
//! its try, on a worker thread with no handler, and the chain probe ran them on the UI
//! thread for every keystroke. Such a path is now an error the dialog states.
void IntroTests::pathUnderAnUnsearchableDirectoryIsReportedNotThrown()
{
#ifdef WIN32
    QSKIP("Needs a directory without search permission, which fs::permissions cannot make on Windows (NTFS ACLs).");
#else
    if (geteuid() == 0) QSKIP("Root may search any directory, so the permission error cannot be produced.");
    QTemporaryDir temp;
    QVERIFY(temp.isValid());
    const fs::path locked{GUIUtil::QStringToPath(temp.path()) / "locked"};
    QVERIFY(fs::create_directories(locked));
    fs::permissions(locked, fs::perms::none);
    // Restore the permission however the test ends, or QTemporaryDir cannot clean up.
    struct Unlock {
        fs::path path;
        ~Unlock() { std::error_code ec; fs::permissions(path, fs::perms::owner_all, ec); }
    } unlock{locked};
    const fs::path datadir{locked / "datadir"};
    // Precondition: this really is the case the throwing overload raises on.
    std::error_code probe_ec;
    (void)fs::status(datadir, probe_ec);
    QVERIFY2(probe_ec, "expected permission denied on a path under a mode-000 directory");

    QVERIFY(!Intro::DataDirHasChainData(datadir, ""));
    QVERIFY(!Intro::DataDirHasChainData(locked, "publictest"));

    Intro intro(nullptr, /*blockchain_size_gb=*/128, /*chain_state_size_gb=*/26);
    QLabel* error_message = intro.findChild<QLabel*>(QStringLiteral("errorMessage"));
    QDialogButtonBox* buttons = intro.findChild<QDialogButtonBox*>(QStringLiteral("buttonBox"));
    QVERIFY(error_message);
    QVERIFY(buttons);
    intro.setDataDirectory(GUIUtil::PathToQString(datadir));
    QTRY_COMPARE(error_message->text(), QStringLiteral("Error: Cannot create data directory here."));
    QVERIFY(!buttons->button(QDialogButtonBox::Ok)->isEnabled());
    // The choice stays offered: nothing visible says a chain is there.
    QVERIFY(!intro.findChild<QCheckBox*>(QStringLiteral("prune"))->isHidden());
#endif
}

//! S0225-C-04: the dialog runs before InitConfig reads the config file, so a chain= set
//! only there was invisible and the existing-chain probe looked in main's directory.
void IntroTests::chainSetOnlyInTheConfigFileSelectsTheProbedNetwork()
{
    QTemporaryDir temp;
    QVERIFY(temp.isValid());
    const fs::path datadir{GUIUtil::QStringToPath(temp.path())};
    const auto write_conf = [&](const char* text) {
        std::ofstream conf{datadir / "quicksilver.conf", std::ios::trunc};
        conf << text;
    };
    const auto fresh_args = [] {
        auto args{std::make_unique<ArgsManager>()};
        SetupChainParamsBaseOptions(*args);
        return args;
    };

    // No config file: main.
    QCOMPARE(Intro::ChainTypeForDataDir(*fresh_args(), datadir), ChainType::MAIN);

    // chain= in the file, among keys the probe does not know (which must not stop it).
    write_conf("rpcuser=someone\nchain=publictest # the test network\nlisten=1\n");
    QCOMPARE(Intro::ChainTypeForDataDir(*fresh_args(), datadir), ChainType::PUBLIC_TEST);

    // The shorthand form.
    write_conf("publictest=1\n");
    QCOMPARE(Intro::ChainTypeForDataDir(*fresh_args(), datadir), ChainType::PUBLIC_TEST);

    // A key inside a network section does not choose the network.
    write_conf("[publictest]\nchain=publictest\n");
    QCOMPARE(Intro::ChainTypeForDataDir(*fresh_args(), datadir), ChainType::MAIN);

    // The command line wins over the file, as it does in InitConfig.
    write_conf("chain=publictest\n");
    {
        const auto args{fresh_args()};
        args->ForceSetArg("-chain", "sandbox");
        QCOMPARE(Intro::ChainTypeForDataDir(*args, datadir), ChainType::SANDBOX);
    }

    // A conflicting combination is InitConfig's to report: the probe uses the command line.
    {
        const auto args{fresh_args()};
        args->ForceSetArg("-sandbox", "1");
        QCOMPARE(Intro::ChainTypeForDataDir(*args, datadir), ChainType::SANDBOX);
    }

    // -conf names another file, relative to the data directory.
    {
        std::ofstream other{datadir / "other.conf"};
        other << "chain=sandbox\n";
    }
    {
        const auto args{fresh_args()};
        args->ForceSetArg("-conf", "other.conf");
        QCOMPARE(Intro::ChainTypeForDataDir(*args, datadir), ChainType::SANDBOX);
    }
}

//! S0292-C-04: datadirExistenceIsNotTheFirstRunQuestion covers the truth table only.
//! This drives showIfNeeded itself, so the input it feeds that table is checked too:
//! "this desktop has been set up" is the presence of strDataDir in QSettings, not the
//! existence of the directory.
void IntroTests::firstRunQuestionComesFromTheSavedDataDirSetting()
{
    QTemporaryDir temp;
    QVERIFY(temp.isValid());
    const fs::path root{GUIUtil::QStringToPath(temp.path())};
    const fs::path configured{root / "configured"};
    fs::create_directories(configured);

    // Point the default data directory into the temporary tree. HOME decides it on
    // POSIX; elsewhere (Windows: %LOCALAPPDATA%\Quicksilver) it stays where it is and
    // is only read, never created.
    const bool had_home{qEnvironmentVariableIsSet("HOME")};
    const QByteArray old_home{qgetenv("HOME")};
    qputenv("HOME", QFile::encodeName(GUIUtil::PathToQString(root / "home")));
    const fs::path default_dir{GUIUtil::QStringToPath(GUIUtil::getDefaultDataDirectory())};
    if (default_dir == root / "home" / ".quicksilver") fs::create_directories(default_dir);
    // The unconfigured half separates "never set up" from "directory missing" only
    // when the default directory exists. Where HOME does not move it and it is
    // absent, the dialog would open for the missing directory alone, so that half
    // proves nothing there and is skipped.
    const bool default_dir_exists{fs::exists(default_dir)};

    QSettings settings;
    const QVariant saved = settings.value("strDataDir");
    const QVariant saved_reset = settings.value("fReset");
    settings.remove("fReset");
    const auto saved_datadir = gArgs.GetArg("-datadir");
    gArgs.ForceSetArg("-datadir", "");
    const ChainType saved_chain = Params().GetChainType();

    // Runs showIfNeeded and cancels any dialog it opens.
    const auto show_if_needed = [&](bool& shown) {
        QTimer driver;
        connect(&driver, &QTimer::timeout, [&] {
            if (auto* intro = qobject_cast<Intro*>(QApplication::activeModalWidget())) intro->reject();
        });
        driver.start(10);
        std::optional<int64_t> prune;
        std::optional<bool> consensus_choice;
        const bool accepted = Intro::showIfNeeded(shown, prune, consensus_choice);
        driver.stop();
        return accepted;
    };

    // Set up before, and the directory it names is there: no dialog.
    settings.setValue("strDataDir", GUIUtil::PathToQString(configured));
    settings.sync();
    bool shown_configured{true};
    const bool accepted_configured = show_if_needed(shown_configured);

    // Never set up, though the default directory exists (F-123): the dialog opens,
    // and cancelling it ends start-up.
    settings.remove("strDataDir");
    settings.sync();
    bool shown_unconfigured{false};
    bool accepted_unconfigured{true};
    bool wrote_setting{true};
    if (default_dir_exists) {
        accepted_unconfigured = show_if_needed(shown_unconfigured);
        wrote_setting = settings.contains("strDataDir");
    }

    SelectParams(saved_chain);
    if (saved_datadir) gArgs.ForceSetArg("-datadir", *saved_datadir);
    else gArgs.LockSettings([](common::Settings& s) { s.forced_settings.erase("datadir"); });
    if (saved.isValid()) settings.setValue("strDataDir", saved);
    else settings.remove("strDataDir");
    if (saved_reset.isValid()) settings.setValue("fReset", saved_reset);
    if (had_home) qputenv("HOME", old_home);
    else qunsetenv("HOME");

    QVERIFY(!shown_configured);
    QVERIFY(accepted_configured);
    if (!default_dir_exists) {
        QSKIP("Unconfigured half skipped: on this platform (Windows) HOME does not move the "
              "default data directory, and it does not exist on this host");
    }
    QVERIFY(shown_unconfigured);
    QVERIFY(!accepted_unconfigured);
    QVERIFY(!wrote_setting);
}

namespace {
//! A desktop that has been set up on main, for the duration of one test: strDataDir names
//! an existing folder, fReset is unset, main's Consensus question is answered, -datadir
//! is not given. Everything it changes is put back when it goes out of scope.
class SetUpDesktop
{
public:
    QTemporaryDir temp;
    fs::path configured;
    QSettings settings;
    QSettings main_network{QSettings::defaultFormat(), QSettings::UserScope, QStringLiteral(QAPP_ORG_NAME), QStringLiteral(QAPP_APP_NAME_DEFAULT)};

    SetUpDesktop()
        : configured{GUIUtil::QStringToPath(temp.path()) / "configured"},
          m_saved_datadir_setting{settings.value("strDataDir")},
          m_saved_reset{settings.value("fReset")},
          m_saved_choice_made{main_network.value(QLatin1String(CONSENSUS_CHOICE_MADE_SETTING))},
          m_saved_datadir_arg{gArgs.GetArg("-datadir")},
          m_saved_chain{Params().GetChainType()}
    {
        fs::create_directories(configured);
        settings.setValue("strDataDir", GUIUtil::PathToQString(configured));
        settings.remove("fReset");
        settings.sync();
        main_network.setValue(QLatin1String(CONSENSUS_CHOICE_MADE_SETTING), true);
        main_network.sync();
        gArgs.ForceSetArg("-datadir", "");
    }
    ~SetUpDesktop()
    {
        gArgs.LockSettings([](common::Settings& s) {
            s.forced_settings.erase("choosedatadir");
            s.forced_settings.erase("resetguisettings");
        });
        SelectParams(m_saved_chain);
        if (m_saved_datadir_arg) gArgs.ForceSetArg("-datadir", *m_saved_datadir_arg);
        else gArgs.LockSettings([](common::Settings& s) { s.forced_settings.erase("datadir"); });
        if (m_saved_datadir_setting.isValid()) settings.setValue("strDataDir", m_saved_datadir_setting);
        else settings.remove("strDataDir");
        if (m_saved_reset.isValid()) settings.setValue("fReset", m_saved_reset);
        else settings.remove("fReset");
        if (m_saved_choice_made.isValid()) main_network.setValue(QLatin1String(CONSENSUS_CHOICE_MADE_SETTING), m_saved_choice_made);
        else main_network.remove(QLatin1String(CONSENSUS_CHOICE_MADE_SETTING));
    }

    //! The outcome of one showIfNeeded call whose dialog, if it opens, `answer` closes.
    struct Run {
        bool shown{false};
        bool accepted{false};
        //! What the dialog showed: folder editable, Consensus offered. Empty when not shown.
        QString dialog;
        std::optional<bool> consensus_choice;
    };
    Run run(const std::function<void(Intro&)>& answer)
    {
        Run result;
        QTimer driver;
        QObject::connect(&driver, &QTimer::timeout, [&] {
            if (auto* intro = qobject_cast<Intro*>(QApplication::activeModalWidget())) {
                const auto* path = intro->findChild<QLineEdit*>(QStringLiteral("dataDirectory"));
                const auto* consensus = intro->findChild<QCheckBox*>(QStringLiteral("consensus"));
                result.dialog = QStringLiteral("folder=%1 consensus=%2")
                                    .arg(path && path->isEnabled())
                                    .arg(consensus && consensus->isVisibleTo(intro));
                answer(*intro);
            }
        });
        driver.start(10);
        std::optional<int64_t> prune;
        result.accepted = Intro::showIfNeeded(result.shown, prune, result.consensus_choice);
        driver.stop();
        settings.sync();
        return result;
    }

private:
    const QVariant m_saved_datadir_setting;
    const QVariant m_saved_reset;
    const QVariant m_saved_choice_made;
    const std::optional<std::string> m_saved_datadir_arg;
    const ChainType m_saved_chain;
};
} // namespace

//! S0292-C-04 (remainder): on a desktop that has been set up, three things still open the
//! dialog: -choosedatadir, fReset in the settings, and -resetguisettings. Each is checked
//! against the same set-up desktop, which on its own opens nothing; a cancelled dialog
//! ends start-up and writes nothing.
void IntroTests::overridesReopenTheDialogOnASetUpDesktop()
{
    SetUpDesktop desktop;
    QVERIFY(desktop.temp.isValid());
    const QString configured{GUIUtil::PathToQString(desktop.configured)};
    const auto cancel = [](Intro& intro) { intro.reject(); };

    const SetUpDesktop::Run plain{desktop.run(cancel)};
    QVERIFY(!plain.shown);
    QVERIFY(plain.accepted);

    // -choosedatadir: the folder can be changed; main's answered question is not asked.
    gArgs.ForceSetArg("-choosedatadir", "1");
    const SetUpDesktop::Run choose{desktop.run(cancel)};
    gArgs.LockSettings([](common::Settings& s) { s.forced_settings.erase("choosedatadir"); });
    QVERIFY(choose.shown);
    QVERIFY(!choose.accepted);
    QCOMPARE(choose.dialog, QStringLiteral("folder=1 consensus=0"));
    QCOMPARE(choose.consensus_choice, std::nullopt);

    // fReset, written by "Reset options": the folder stays locked to the one in use.
    desktop.settings.setValue("fReset", true);
    const SetUpDesktop::Run reset{desktop.run(cancel)};
    QVERIFY(reset.shown);
    QVERIFY(!reset.accepted);
    QCOMPARE(reset.dialog, QStringLiteral("folder=0 consensus=0"));
    // Cancelled: the request stands for the next start.
    QVERIFY(desktop.settings.value("fReset").toBool());
    desktop.settings.remove("fReset");

    // -resetguisettings clears the network's settings, its answer with them, so the
    // Consensus question is asked again.
    gArgs.ForceSetArg("-resetguisettings", "1");
    const SetUpDesktop::Run reset_gui{desktop.run(cancel)};
    gArgs.LockSettings([](common::Settings& s) { s.forced_settings.erase("resetguisettings"); });
    QVERIFY(reset_gui.shown);
    QVERIFY(!reset_gui.accepted);
    QCOMPARE(reset_gui.dialog, QStringLiteral("folder=0 consensus=1"));

    // None of the cancelled dialogs moved the folder.
    QCOMPARE(desktop.settings.value("strDataDir").toString(), configured);
    QVERIFY(!desktop.settings.contains("fReset"));
}

//! S0292-C-04 (remainder): accepting the dialog saves the folder it names as strDataDir,
//! creates it with its vaults folder, and clears a pending fReset.
void IntroTests::acceptSavesTheFolderAndClearsTheResetRequest()
{
    SetUpDesktop desktop;
    QVERIFY(desktop.temp.isValid());
    const fs::path chosen{GUIUtil::QStringToPath(desktop.temp.path()) / "chosen" / "data"};

    // fReset alone: the folder in use is kept, and the request is cleared.
    desktop.settings.setValue("fReset", true);
    const SetUpDesktop::Run kept{desktop.run([](Intro& intro) { intro.accept(); })};
    QVERIFY(kept.shown);
    QVERIFY(kept.accepted);
    QCOMPARE(desktop.settings.value("strDataDir").toString(), GUIUtil::PathToQString(desktop.configured));
    QVERIFY(desktop.settings.contains("fReset") && !desktop.settings.value("fReset").toBool());

    // -choosedatadir with a new folder: saved, and created with its vaults folder.
    desktop.settings.setValue("fReset", true);
    gArgs.ForceSetArg("-choosedatadir", "1");
    const SetUpDesktop::Run moved{desktop.run([&](Intro& intro) {
        intro.setDataDirectory(GUIUtil::PathToQString(chosen));
        intro.accept();
    })};
    QVERIFY(moved.shown);
    QVERIFY(moved.accepted);
    QCOMPARE(desktop.settings.value("strDataDir").toString(), GUIUtil::PathToQString(chosen));
    QVERIFY(desktop.settings.contains("fReset") && !desktop.settings.value("fReset").toBool());
    QVERIFY(fs::is_directory(chosen));
    QVERIFY(fs::is_directory(chosen / "vaults"));
}

//! S0225-C-06: -prune given to this run locks the box, so no choice is made in the
//! dialog. The value it returned was forced over the argument and written to settings,
//! so -prune=1 (manual pruning) came back as the automatic default target, this run and
//! every later one.
void IntroTests::pruneArgumentLocksTheChoiceAndNothingIsWritten()
{
    gArgs.ForceSetArg("-prune", "1");
    struct Unforce {
        ~Unforce() { gArgs.LockSettings([](common::Settings& s) { s.forced_settings.erase("prune"); }); }
    } unforce;

    Intro intro(nullptr, /*blockchain_size_gb=*/128, /*chain_state_size_gb=*/26);
    QCheckBox* prune = intro.findChild<QCheckBox*>(QStringLiteral("prune"));
    QVERIFY(prune);
    QVERIFY(prune->isChecked());
    QVERIFY(!prune->isEnabled());
    QVERIFY(!intro.getPruneMiB().has_value());
}

//! F-720: a network's Consensus question is answered once, either way. An opt-in saved
//! by an older version, before the "choice made" key existed, counts as an answer.
void IntroTests::consensusChoiceNeededTable()
{
    QVERIFY(Intro::ConsensusChoiceNeeded(/*choice_made=*/false, /*consensus_enabled=*/false));
    QVERIFY(!Intro::ConsensusChoiceNeeded(/*choice_made=*/false, /*consensus_enabled=*/true));
    QVERIFY(!Intro::ConsensusChoiceNeeded(/*choice_made=*/true, /*consensus_enabled=*/false));
    QVERIFY(!Intro::ConsensusChoiceNeeded(/*choice_made=*/true, /*consensus_enabled=*/true));
}

//! F-720: a configured desktop's first visit to a developer network shows the dialog,
//! for that network's Consensus choice. Main is asked only on the desktop's first run.
void IntroTests::developerNetworkFirstVisitShowsIntro()
{
    // The rule.
    QVERIFY(Intro::IsNeeded(/*desktop_configured=*/true, /*datadir_exists=*/true, ChainType::PUBLIC_TEST, /*choice_made=*/false, /*consensus_enabled=*/false));
    QVERIFY(Intro::IsNeeded(/*desktop_configured=*/true, /*datadir_exists=*/true, ChainType::SANDBOX, /*choice_made=*/false, /*consensus_enabled=*/false));
    QVERIFY(!Intro::IsNeeded(/*desktop_configured=*/true, /*datadir_exists=*/true, ChainType::MAIN, /*choice_made=*/false, /*consensus_enabled=*/false));
    QVERIFY(!Intro::IsNeeded(/*desktop_configured=*/true, /*datadir_exists=*/true, ChainType::PUBLIC_TEST, /*choice_made=*/true, /*consensus_enabled=*/false));
    QVERIFY(!Intro::IsNeeded(/*desktop_configured=*/true, /*datadir_exists=*/true, ChainType::PUBLIC_TEST, /*choice_made=*/false, /*consensus_enabled=*/true));

    // The input showIfNeeded feeds it: publictest's own settings file, read before the
    // application is renamed for that network.
    QTemporaryDir temp;
    QVERIFY(temp.isValid());
    const fs::path configured{GUIUtil::QStringToPath(temp.path()) / "configured"};
    fs::create_directories(configured);
    QSettings settings;
    const QVariant saved = settings.value("strDataDir");
    const QVariant saved_reset = settings.value("fReset");
    settings.remove("fReset");
    settings.setValue("strDataDir", GUIUtil::PathToQString(configured));
    settings.sync();
    QSettings publictest{QSettings::defaultFormat(), QSettings::UserScope, QStringLiteral(QAPP_ORG_NAME), QStringLiteral(QAPP_APP_NAME_PUBLIC_TEST)};
    publictest.clear();
    publictest.sync();
    QSettings main_network{QSettings::defaultFormat(), QSettings::UserScope, QStringLiteral(QAPP_ORG_NAME), QStringLiteral(QAPP_APP_NAME_DEFAULT)};
    main_network.clear();
    main_network.sync();
    const auto saved_datadir = gArgs.GetArg("-datadir");
    gArgs.ForceSetArg("-datadir", "");
    const ChainType saved_chain = Params().GetChainType();

    // Runs showIfNeeded and cancels any dialog it opens.
    const auto show_if_needed = [&](bool& shown) {
        QTimer driver;
        connect(&driver, &QTimer::timeout, [&] {
            if (auto* intro = qobject_cast<Intro*>(QApplication::activeModalWidget())) intro->reject();
        });
        driver.start(10);
        std::optional<int64_t> prune;
        std::optional<bool> consensus_choice;
        const bool accepted = Intro::showIfNeeded(shown, prune, consensus_choice);
        driver.stop();
        return accepted;
    };

    bool shown_main{true};
    const bool accepted_main = show_if_needed(shown_main);

    gArgs.ForceSetArg("-chain", "publictest");
    bool shown_publictest{false};
    const bool accepted_publictest = show_if_needed(shown_publictest);
    publictest.sync();
    const bool cancel_wrote_choice{publictest.contains(QLatin1String(CONSENSUS_CHOICE_MADE_SETTING)) ||
                                   publictest.contains(QLatin1String(CONSENSUS_ENABLED_SETTING))};

    // Answered on publictest: no dialog.
    publictest.setValue(QLatin1String(CONSENSUS_CHOICE_MADE_SETTING), true);
    publictest.sync();
    bool shown_answered{true};
    const bool accepted_answered = show_if_needed(shown_answered);

    gArgs.LockSettings([](common::Settings& s) { s.forced_settings.erase("chain"); });
    SelectParams(saved_chain);
    if (saved_datadir) gArgs.ForceSetArg("-datadir", *saved_datadir);
    else gArgs.LockSettings([](common::Settings& s) { s.forced_settings.erase("datadir"); });
    if (saved.isValid()) settings.setValue("strDataDir", saved);
    else settings.remove("strDataDir");
    if (saved_reset.isValid()) settings.setValue("fReset", saved_reset);
    publictest.clear();

    QVERIFY(!shown_main);
    QVERIFY(accepted_main);
    QVERIFY(shown_publictest);
    // Cancelled: start-up ends, as on a first run, and nothing is recorded for publictest.
    QVERIFY(!accepted_publictest);
    QVERIFY(!cancel_wrote_choice);
    QVERIFY(!shown_answered);
    QVERIFY(accepted_answered);
}

//! F-720: vault-first opt-in. The box is offered unticked, and an untouched box is a
//! decline. A dialog that does not offer it has no answer to give.
void IntroTests::consensusBoxUntickedByDefault()
{
    {
        Intro intro(nullptr, /*blockchain_size_gb=*/1, /*chain_state_size_gb=*/1);
        intro.setConsensusOffered(true);
        QCheckBox* box = intro.findChild<QCheckBox*>(QStringLiteral("consensus"));
        QVERIFY(box);
        QVERIFY(box->isVisibleTo(&intro));
        QVERIFY(!box->isChecked());
        QCOMPARE(intro.getConsensusChoice(), std::optional<bool>{false});
        box->setChecked(true);
        QCOMPARE(intro.getConsensusChoice(), std::optional<bool>{true});
    }
    {
        Intro intro(nullptr, /*blockchain_size_gb=*/1, /*chain_state_size_gb=*/1);
        QCheckBox* box = intro.findChild<QCheckBox*>(QStringLiteral("consensus"));
        QVERIFY(box);
        QVERIFY(!box->isVisibleTo(&intro));
        QCOMPARE(intro.getConsensusChoice(), std::nullopt);
        intro.setConsensusOffered(false);
        QCOMPARE(intro.getConsensusChoice(), std::nullopt);
    }
}

//! F-720, C2: the data folder is shared by every network, so a developer network's
//! dialog shows it locked. -choosedatadir is an explicit request to move it.
void IntroTests::folderLockedOnDeveloperNetwork()
{
    const auto folder_state = [](const Intro& intro) {
        const auto* default_button = intro.findChild<QRadioButton*>(QStringLiteral("dataDirDefault"));
        const auto* custom_button = intro.findChild<QRadioButton*>(QStringLiteral("dataDirCustom"));
        const auto* path = intro.findChild<QLineEdit*>(QStringLiteral("dataDirectory"));
        const auto* ellipsis = intro.findChild<QPushButton*>(QStringLiteral("ellipsisButton"));
        const auto* locked_line = intro.findChild<QLabel*>(QStringLiteral("lblFolderLocked"));
        if (!default_button || !custom_button || !path || !ellipsis || !locked_line) return QStringLiteral("missing widget");
        return QStringLiteral("default=%1 custom=%2 path=%3 ellipsis=%4 line=%5")
            .arg(default_button->isEnabled()).arg(custom_button->isEnabled()).arg(path->isEnabled())
            .arg(ellipsis->isEnabled()).arg(locked_line->isVisibleTo(&intro));
    };
    const QString locked{QStringLiteral("default=0 custom=0 path=0 ellipsis=0 line=1")};

    {
        Intro intro(nullptr, /*blockchain_size_gb=*/1, /*chain_state_size_gb=*/1);
        intro.setDataDirectory(QStringLiteral("/somewhere/custom"));
        QCOMPARE(folder_state(intro), QStringLiteral("default=1 custom=1 path=1 ellipsis=1 line=0"));
        intro.setFolderLocked(true);
        QCOMPARE(folder_state(intro), locked);
        QCOMPARE(intro.findChild<QLabel*>(QStringLiteral("lblFolderLocked"))->text(),
                 QStringLiteral("This folder is shared by all networks and can only be changed on first run."));
        // Setting the directory again (the default-folder radio does this) keeps it locked.
        intro.setDataDirectory(QStringLiteral("/somewhere/else"));
        QCOMPARE(folder_state(intro), locked);
    }

    // Through showIfNeeded: a configured desktop's publictest dialog, without and with
    // -choosedatadir.
    QTemporaryDir temp;
    QVERIFY(temp.isValid());
    const fs::path configured{GUIUtil::QStringToPath(temp.path()) / "configured"};
    fs::create_directories(configured);
    QSettings settings;
    const QVariant saved = settings.value("strDataDir");
    const QVariant saved_reset = settings.value("fReset");
    settings.remove("fReset");
    settings.setValue("strDataDir", GUIUtil::PathToQString(configured));
    settings.sync();
    QSettings publictest{QSettings::defaultFormat(), QSettings::UserScope, QStringLiteral(QAPP_ORG_NAME), QStringLiteral(QAPP_APP_NAME_PUBLIC_TEST)};
    publictest.clear();
    publictest.sync();
    const auto saved_datadir = gArgs.GetArg("-datadir");
    gArgs.ForceSetArg("-datadir", "");
    gArgs.ForceSetArg("-chain", "publictest");
    const ChainType saved_chain = Params().GetChainType();

    const auto state_shown = [&] {
        QString state{QStringLiteral("not shown")};
        QTimer driver;
        connect(&driver, &QTimer::timeout, [&] {
            if (auto* intro = qobject_cast<Intro*>(QApplication::activeModalWidget())) {
                state = folder_state(*intro);
                intro->reject();
            }
        });
        driver.start(10);
        bool shown{false};
        std::optional<int64_t> prune;
        std::optional<bool> consensus_choice;
        Intro::showIfNeeded(shown, prune, consensus_choice);
        driver.stop();
        return state;
    };
    const QString state_plain = state_shown();
    gArgs.ForceSetArg("-choosedatadir", "1");
    const QString state_choose = state_shown();

    gArgs.LockSettings([](common::Settings& s) {
        s.forced_settings.erase("chain");
        s.forced_settings.erase("choosedatadir");
    });
    SelectParams(saved_chain);
    if (saved_datadir) gArgs.ForceSetArg("-datadir", *saved_datadir);
    else gArgs.LockSettings([](common::Settings& s) { s.forced_settings.erase("datadir"); });
    if (saved.isValid()) settings.setValue("strDataDir", saved);
    else settings.remove("strDataDir");
    if (saved_reset.isValid()) settings.setValue("fReset", saved_reset);
    publictest.clear();

    QCOMPARE(state_plain, locked);
    QCOMPARE(state_choose, QStringLiteral("default=1 custom=1 path=1 ellipsis=1 line=0"));
}

//! F-720: S1-S4 as the owner signed them on 2026-11-30, character for character, with
//! each network's own figures. Written out, not computed, so a reworded string or a
//! moved chainparams figure fails here and is read again.
void IntroTests::signedStringsVerbatim()
{
    const auto storage_text = [](const CChainParams& params, ChainType chain) {
        Intro intro(nullptr, params.AssumedBlockchainSize(), params.AssumedChainStateSize());
        intro.setNetwork(chain, Intro::NetworkName(chain));
        return intro.findChild<QLabel*>(QStringLiteral("sizeWarningLabel"))->text();
    };
    // S1, main and public test (1 + 1 GB).
    QCOMPARE(storage_text(*CChainParams::Main(), ChainType::MAIN),
             QStringLiteral("Quicksilver keeps your vault in the folder below. If you enable Consensus, it also keeps a copy of the Quicksilver blockchain there: about 2 GB in the first year (1 GB of block data and 1 GB of chain state), growing after that."));
    QCOMPARE(storage_text(*CChainParams::PublicTest(), ChainType::PUBLIC_TEST),
             QStringLiteral("Quicksilver keeps your vault in the folder below. If you enable Consensus, it also keeps a copy of the Quicksilver Public Test Network blockchain there: about 2 GB in the first year (1 GB of block data and 1 GB of chain state), growing after that."));
    // S4, sandbox (0 + 0): no figure, never "0 GB".
    const QString sandbox{storage_text(*CChainParams::Sandbox({}), ChainType::SANDBOX)};
    QCOMPARE(sandbox,
             QStringLiteral("Quicksilver keeps your vault in the folder below. If you enable Consensus, it also keeps a copy of the Quicksilver Sandbox blockchain there. This network has no published storage estimate."));
    QVERIFY(!sandbox.contains(QStringLiteral("0 GB")));

    // Distinct figures land in their own places: %3 the sum, %4 block data, %5 chain state.
    {
        Intro intro(nullptr, /*blockchain_size_gb=*/6, /*chain_state_size_gb=*/5);
        QVERIFY(intro.findChild<QLabel*>(QStringLiteral("sizeWarningLabel"))->text().endsWith(
            QStringLiteral("there: about 11 GB in the first year (6 GB of block data and 5 GB of chain state), growing after that.")));
    }

    // S2 and S3.
    Intro intro(nullptr, /*blockchain_size_gb=*/1, /*chain_state_size_gb=*/1);
    QCheckBox* box = intro.findChild<QCheckBox*>(QStringLiteral("consensus"));
    QVERIFY(box);
    QCOMPARE(box->text(), QStringLiteral("Enable Consensus"));
    QCOMPARE(box->toolTip(), QStringLiteral("Consensus verifies the blockchain on this computer. The vault needs it to see incoming payments and to send. You can turn it on later from Home."));
    QCOMPARE(intro.findChild<QLabel*>(QStringLiteral("lblFolderLocked"))->text(),
             QStringLiteral("This folder is shared by all networks and can only be changed on first run."));
    // S8: one term for the chain in the prune box.
    QCOMPARE(intro.findChild<QCheckBox*>(QStringLiteral("prune"))->text(), QStringLiteral("Limit blockchain storage to"));
}
