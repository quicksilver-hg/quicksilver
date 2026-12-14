// Copyright (c) 2018-2022 The Bitcoin Core developers
// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <boost/test/unit_test.hpp>

#include <test/util/setup_common.h>
#include <util/check.h>
#include <util/fs.h>
#include <util/translation.h>
#include <sqlite3.h>
#include <vault/sqlite.h>
#include <vault/test/util.h>
#include <vault/vaultdb.h>
#include <vault/vaultutil.h> // for VAULT_FLAG_DESCRIPTORS

#include <fstream>
#include <algorithm>
#include <memory>
#include <string>
#include <stdexcept>

inline std::ostream& operator<<(std::ostream& os, const std::pair<const SerializeData, SerializeData>& kv)
{
    Span key{kv.first}, value{kv.second};
    os << "(\"" << std::string_view{reinterpret_cast<const char*>(key.data()), key.size()} << "\", \""
       << std::string_view{reinterpret_cast<const char*>(value.data()), value.size()} << "\")";
    return os;
}

namespace vault {

inline std::span<const std::byte> StringBytes(std::string_view str)
{
    return std::as_bytes(std::span{str});
}

static SerializeData StringData(std::string_view str)
{
    auto bytes = StringBytes(str);
    return SerializeData{bytes.begin(), bytes.end()};
}

static void CheckPrefix(DatabaseBatch& batch, Span<const std::byte> prefix, MockableData expected)
{
    std::unique_ptr<DatabaseCursor> cursor = batch.GetNewPrefixCursor(prefix);
    MockableData actual;
    while (true) {
        DataStream key, value;
        DatabaseCursor::Status status = cursor->Next(key, value);
        if (status == DatabaseCursor::Status::DONE) break;
        BOOST_CHECK(status == DatabaseCursor::Status::MORE);
        BOOST_CHECK(
            actual.emplace(SerializeData(key.begin(), key.end()), SerializeData(value.begin(), value.end())).second);
    }
    BOOST_CHECK_EQUAL_COLLECTIONS(actual.begin(), actual.end(), expected.begin(), expected.end());
}

BOOST_FIXTURE_TEST_SUITE(db_tests, BasicTestingSetup)

static std::vector<std::unique_ptr<VaultDatabase>> TestDatabases(const fs::path& path_root)
{
    std::vector<std::unique_ptr<VaultDatabase>> dbs;
    DatabaseOptions options;
    DatabaseStatus status;
    bilingual_str error;
    dbs.emplace_back(MakeSQLiteDatabase(path_root / "sqlite", options, status, error));
    // A null database would be dereferenced by every caller (S0205-C-02).
    BOOST_REQUIRE_MESSAGE(dbs.back(), error.original);
    dbs.emplace_back(CreateMockableVaultDatabase());
    return dbs;
}

BOOST_AUTO_TEST_CASE(sqlite_erase_zeroes_the_record)
{
    DatabaseOptions options;
    DatabaseStatus status;
    bilingual_str error;
    auto database{MakeSQLiteDatabase(m_path_root / "secure-delete", options, status, error)};
    BOOST_REQUIRE(database);
    sqlite3_stmt* pragma{nullptr};
    BOOST_REQUIRE_EQUAL(sqlite3_prepare_v2(database->m_db, "PRAGMA secure_delete", -1, &pragma, nullptr), SQLITE_OK);
    BOOST_REQUIRE_EQUAL(sqlite3_step(pragma), SQLITE_ROW);
    BOOST_CHECK_EQUAL(sqlite3_column_int(pragma, 0), 1);
    sqlite3_finalize(pragma);

    const std::string secret{"distinctive-plaintext-key-012345"};
    {
        auto batch{database->MakeBatch()};
        BOOST_REQUIRE(batch->Write(std::string{"erased-key"}, secret));
        BOOST_REQUIRE(batch->Erase(std::string{"erased-key"}));
    }
    const fs::path file_path{fs::PathFromString(database->Filename())};
    database->Close();
    AutoFile file{fsbridge::fopen(file_path, "rb")};
    BOOST_REQUIRE(!file.IsNull());
    std::vector<unsigned char> bytes(fs::file_size(file_path));
    file.read(std::as_writable_bytes(std::span{bytes}));
    BOOST_CHECK(std::search(bytes.begin(), bytes.end(), secret.begin(), secret.end()) == bytes.end());
}
BOOST_AUTO_TEST_CASE(db_cursor_prefix_range_test)
{
    // Test each supported db
    for (const auto& database : TestDatabases(m_path_root)) {
        std::vector<std::string> prefixes = {"", "FIRST", "SECOND", "P\xfe\xff", "P\xff\x01", "\xff\xff"};

        std::unique_ptr<DatabaseBatch> handler = Assert(database)->MakeBatch();
        for (unsigned int i = 0; i < 10; i++) {
            for (const auto& prefix : prefixes) {
                BOOST_CHECK(handler->Write(std::make_pair(prefix, i), i));
            }
        }

        // Now read all the items by prefix and verify that each element gets parsed correctly
        for (const auto& prefix : prefixes) {
            DataStream s_prefix;
            s_prefix << prefix;
            std::unique_ptr<DatabaseCursor> cursor = handler->GetNewPrefixCursor(s_prefix);
            DataStream key;
            DataStream value;
            for (int i = 0; i < 10; i++) {
                DatabaseCursor::Status status = cursor->Next(key, value);
                BOOST_CHECK_EQUAL(status, DatabaseCursor::Status::MORE);

                std::string key_back;
                unsigned int i_back;
                key >> key_back >> i_back;
                BOOST_CHECK_EQUAL(key_back, prefix);

                unsigned int value_back;
                value >> value_back;
                BOOST_CHECK_EQUAL(value_back, i_back);
            }

            // Let's now read it once more, it should return DONE
            BOOST_CHECK(cursor->Next(key, value) == DatabaseCursor::Status::DONE);
        }
        handler.reset();
        database->Close();
    }
}

// Lower level DatabaseBase::GetNewPrefixCursor test, to cover cases that aren't
// covered in the higher level test above. The higher level test uses
// serialized strings which are prefixed with string length, so it doesn't test
// truly empty prefixes or prefixes that begin with \xff
BOOST_AUTO_TEST_CASE(db_cursor_prefix_byte_test)
{
    const MockableData::value_type
        e{StringData(""), StringData("e")},
        p{StringData("prefix"), StringData("p")},
        ps{StringData("prefixsuffix"), StringData("ps")},
        f{StringData("\xff"), StringData("f")},
        fs{StringData("\xffsuffix"), StringData("fs")},
        ff{StringData("\xff\xff"), StringData("ff")},
        ffs{StringData("\xff\xffsuffix"), StringData("ffs")};
    for (const auto& database : TestDatabases(m_path_root)) {
        std::unique_ptr<DatabaseBatch> batch = database->MakeBatch();

        for (const auto& [k, v] : {e, p, ps, f, fs, ff, ffs}) {
            batch->Write(Span{k}, Span{v});
        }

        CheckPrefix(*batch, StringBytes(""), {e, p, ps, f, fs, ff, ffs});
        CheckPrefix(*batch, StringBytes("prefix"), {p, ps});
        CheckPrefix(*batch, StringBytes("\xff"), {f, fs, ff, ffs});
        CheckPrefix(*batch, StringBytes("\xff\xff"), {ff, ffs});
        batch.reset();
        database->Close();
    }
}

// S0205-C-05: ErasePrefix on raw byte prefixes, the same keys as the cursor test
// above. The serialized-string test below cannot reach a prefix that is a true
// byte prefix of a longer key, or one that begins with \xff.
BOOST_AUTO_TEST_CASE(erase_prefix_byte_test)
{
    const MockableData::value_type
        e{StringData(""), StringData("e")},
        p{StringData("prefix"), StringData("p")},
        ps{StringData("prefixsuffix"), StringData("ps")},
        f{StringData("\xff"), StringData("f")},
        fs{StringData("\xffsuffix"), StringData("fs")},
        ff{StringData("\xff\xff"), StringData("ff")},
        ffs{StringData("\xff\xffsuffix"), StringData("ffs")};
    for (const auto& database : TestDatabases(m_path_root)) {
        std::unique_ptr<DatabaseBatch> batch = database->MakeBatch();
        for (const auto& [k, v] : {e, p, ps, f, fs, ff, ffs}) {
            batch->Write(Span{k}, Span{v});
        }

        BOOST_CHECK(batch->ErasePrefix(StringBytes("\xff\xff")));
        CheckPrefix(*batch, StringBytes(""), {e, p, ps, f, fs});
        BOOST_CHECK(batch->ErasePrefix(StringBytes("prefix")));
        CheckPrefix(*batch, StringBytes(""), {e, f, fs});
        BOOST_CHECK(batch->ErasePrefix(StringBytes("\xff")));
        CheckPrefix(*batch, StringBytes(""), {e});
        batch.reset();
        database->Close();
    }
}

BOOST_AUTO_TEST_CASE(db_availability_after_write_error)
{
    // Ensures the database remains accessible without deadlocking after a write error.
    // To simulate the behavior, record overwrites are disallowed, and the test verifies
    // that the database remains active after failing to store an existing record.
    for (const auto& database : TestDatabases(m_path_root)) {
        // Write original record
        std::unique_ptr<DatabaseBatch> batch = database->MakeBatch();
        std::string key = "key";
        std::string value = "value";
        std::string value2 = "value_2";
        BOOST_CHECK(batch->Write(key, value));
        // Attempt to overwrite the record (expect failure)
        BOOST_CHECK(!batch->Write(key, value2, /*fOverwrite=*/false));
        // Successfully overwrite the record
        BOOST_CHECK(batch->Write(key, value2, /*fOverwrite=*/true));
        // Sanity-check; read and verify the overwritten value
        std::string read_value;
        BOOST_CHECK(batch->Read(key, read_value));
        BOOST_CHECK_EQUAL(read_value, value2);
    }
}

// Verify 'ErasePrefix' functionality using db keys similar to the ones used by the vault.
// Keys are in the form of std::pair<TYPE, ENTRY_ID>
BOOST_AUTO_TEST_CASE(erase_prefix)
{
    const std::string key = "key";
    const std::string key2 = "key2";
    const std::string value = "value";
    const std::string value2 = "value_2";
    auto make_key = [](std::string type, std::string id) { return std::make_pair(type, id); };

    for (const auto& database : TestDatabases(m_path_root)) {
        std::unique_ptr<DatabaseBatch> batch = database->MakeBatch();

        // Write two entries with the same key type prefix, a third one with a different prefix
        // and a fourth one with the type-id values inverted
        BOOST_CHECK(batch->Write(make_key(key, value), value));
        BOOST_CHECK(batch->Write(make_key(key, value2), value2));
        BOOST_CHECK(batch->Write(make_key(key2, value), value));
        BOOST_CHECK(batch->Write(make_key(value, key), value));

        // Erase the ones with the same prefix and verify result
        BOOST_CHECK(batch->TxnBegin());
        BOOST_CHECK(batch->ErasePrefix(DataStream() << key));
        BOOST_CHECK(batch->TxnCommit());

        BOOST_CHECK(!batch->Exists(make_key(key, value)));
        BOOST_CHECK(!batch->Exists(make_key(key, value2)));
        // Also verify that entries with a different prefix were not erased
        BOOST_CHECK(batch->Exists(make_key(key2, value)));
        BOOST_CHECK(batch->Exists(make_key(value, key)));
    }
}

// Test-only statement execution error
constexpr int TEST_SQLITE_ERROR = -999;

class DbExecBlocker : public SQliteExecHandler
{
private:
    SQliteExecHandler m_base_exec;
    std::set<std::string> m_blocked_statements;
public:
    DbExecBlocker(std::set<std::string> blocked_statements) : m_blocked_statements(blocked_statements) {}
    int Exec(SQLiteDatabase& database, const std::string& statement) override {
        if (m_blocked_statements.contains(statement)) return TEST_SQLITE_ERROR;
        return m_base_exec.Exec(database, statement);
    }
};

class FailReopenSQLiteDatabase : public SQLiteDatabase {
public:
    using SQLiteDatabase::SQLiteDatabase;
    bool fail_open{false};
    void Open() override
    {
        if (fail_open) throw std::runtime_error("injected reopen failure");
        SQLiteDatabase::Open();
    }
};

BOOST_AUTO_TEST_CASE(reopen_failure_releases_write_semaphore)
{
    DatabaseOptions options;
    const fs::path dir{m_path_root / "reopen-failure"};
    FailReopenSQLiteDatabase database{dir, dir / "vault.dat", options};
    auto batch{std::make_unique<SQLiteBatch>(database)};
    BOOST_REQUIRE(batch->TxnBegin());
    BOOST_REQUIRE(batch->Write(std::string{"key"}, std::string{"value"}));
    batch->SetExecHandler(std::make_unique<DbExecBlocker>(std::set<std::string>{"ROLLBACK TRANSACTION"}));
    database.fail_open = true;
    batch.reset(); // destructor must swallow the injected reopen exception
    database.fail_open = false;
    database.Open();
    auto next{database.MakeBatch()};
    BOOST_CHECK(next->Write(std::string{"after"}, std::string{"ok"}));
}

BOOST_AUTO_TEST_CASE(run_within_txn_aborts_after_callback_throw)
{
    DatabaseOptions options;
    DatabaseStatus status;
    bilingual_str error;
    auto database{MakeSQLiteDatabase(m_path_root / "txn-throw", options, status, error)};
    BOOST_REQUIRE_MESSAGE(database, error.original);
    BOOST_CHECK(!RunWithinTxn(*database, "injected callback", [](VaultBatch& batch) -> bool {
        if (!batch.WriteName("addr", "label")) return false;
        throw std::runtime_error("injected callback failure");
    }));
    BOOST_CHECK(!database->HasActiveTxn());
    auto batch{database->MakeBatch()};
    BOOST_CHECK(!batch->Exists(std::make_pair(DBKeys::NAME, std::string{"addr"})));
    BOOST_CHECK(batch->Write(std::string{"after"}, std::string{"ok"}));
}

BOOST_AUTO_TEST_CASE(batch_constructor_finalizes_on_prepare_failure)
{
    DatabaseOptions options;
    DatabaseStatus status;
    bilingual_str error;
    auto database{MakeSQLiteDatabase(m_path_root / "missing-table", options, status, error)};
    BOOST_REQUIRE_MESSAGE(database, error.original);
    // As a view, "main" lets the SELECT prepare and the INSERT fail, so the batch
    // throws with one statement already prepared; it must be finalized.
    BOOST_REQUIRE_EQUAL(sqlite3_exec(database->m_db, "DROP TABLE main; CREATE VIEW main AS SELECT x'00' AS key, x'00' AS value", nullptr, nullptr, nullptr), SQLITE_OK);
    BOOST_CHECK_THROW(SQLiteBatch{*database}, std::runtime_error);
    BOOST_CHECK(sqlite3_next_stmt(database->m_db, nullptr) == nullptr);
    BOOST_REQUIRE_EQUAL(sqlite3_exec(database->m_db, "DROP VIEW main; CREATE TABLE main(key BLOB PRIMARY KEY NOT NULL, value BLOB NOT NULL)", nullptr, nullptr, nullptr), SQLITE_OK);
    auto batch{database->MakeBatch()};
    BOOST_CHECK(batch->Write(std::string{"key"}, std::string{"value"}));
}

BOOST_AUTO_TEST_CASE(txn_close_failure_dangling_txn)
{
    // Verifies that there is no active dangling, to-be-reversed db txn
    // after the batch object that initiated it is destroyed.
    DatabaseOptions options;
    DatabaseStatus status;
    bilingual_str error;
    std::unique_ptr<SQLiteDatabase> database = MakeSQLiteDatabase(m_path_root / "sqlite", options, status, error);
    BOOST_REQUIRE_MESSAGE(database, error.original);

    std::string key = "key";
    std::string value = "value";

    std::unique_ptr<SQLiteBatch> batch = std::make_unique<SQLiteBatch>(*database);
    BOOST_CHECK(batch->TxnBegin());
    BOOST_CHECK(batch->Write(key, value));
    // Set a handler to prevent txn abortion during destruction.
    // Mimicking a db statement execution failure.
    batch->SetExecHandler(std::make_unique<DbExecBlocker>(std::set<std::string>{"ROLLBACK TRANSACTION"}));
    // Destroy batch
    batch.reset();

    // Ensure there is no dangling, to-be-reversed db txn
    BOOST_CHECK(!database->HasActiveTxn());

    // And, just as a sanity check; verify that new batchs only write what they suppose to write
    // and nothing else.
    std::string key2 = "key2";
    std::unique_ptr<SQLiteBatch> batch2 = std::make_unique<SQLiteBatch>(*database);
    BOOST_CHECK(batch2->Write(key2, value));
    // The first key must not exist
    BOOST_CHECK(!batch2->Exists(key));
}

//! Batches on one database share its SQLite connection, so an uncommitted write
//! is visible to a second batch; what the second batch cannot do is commit or
//! abort the transaction the first one opened (S0205-C-01).
BOOST_AUTO_TEST_CASE(second_batch_cannot_end_another_batchs_txn)
{
    std::string key = "key";
    std::string value = "value";
    std::string value2 = "value_2";

    DatabaseOptions options;
    DatabaseStatus status;
    bilingual_str error;
    const auto& database = MakeSQLiteDatabase(m_path_root / "sqlite", options, status, error);
    BOOST_REQUIRE_MESSAGE(database, error.original);

    std::unique_ptr<DatabaseBatch> handler = database->MakeBatch();

    // Start db txn, write key and check the key does exist within the db txn.
    BOOST_CHECK(handler->TxnBegin());
    BOOST_CHECK(handler->Write(key, value));
    BOOST_CHECK(handler->Exists(key));

    // A second batch on the same connection already sees the uncommitted key.
    std::unique_ptr<DatabaseBatch> handler2 = database->MakeBatch();
    BOOST_CHECK(handler2->Exists(key));

    // Attempt to commit the handler txn calling the handler2 methods.
    // Which, must not be possible.
    BOOST_CHECK(!handler2->TxnCommit());
    BOOST_CHECK(!handler2->TxnAbort());

    // Only the first handler can commit the changes.
    BOOST_CHECK(handler->TxnCommit());
    // And, once commit is completed, handler2 can read the record
    std::string read_value;
    BOOST_CHECK(handler2->Read(key, read_value));
    BOOST_CHECK_EQUAL(read_value, value);

    // Also, once txn is committed, single write statements are re-enabled.
    // Which means that handler2 can read the record changes directly.
    BOOST_CHECK(handler->Write(key, value2, /*fOverwrite=*/true));
    BOOST_CHECK(handler2->Read(key, read_value));
    BOOST_CHECK_EQUAL(read_value, value2);
}
BOOST_AUTO_TEST_SUITE_END()
} // namespace vault
