// Copyright (c) 2011-2021 The Bitcoin Core developers
// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <common/settings.h>

#include <test/util/setup_common.h>
#include <test/util/str.h>

#include <boost/test/unit_test.hpp>
#include <common/args.h>
#include <univalue.h>
#include <util/chaintype.h>
#include <util/fs.h>
#include <util/strencodings.h>
#include <util/string.h>

#include <fstream>
#include <map>
#include <string>
#include <system_error>
#include <vector>

using util::ToString;

inline bool operator==(const common::SettingsValue& a, const common::SettingsValue& b)
{
    return a.write() == b.write();
}

inline std::ostream& operator<<(std::ostream& os, const common::SettingsValue& value)
{
    os << value.write();
    return os;
}

inline std::ostream& operator<<(std::ostream& os, const std::pair<std::string, common::SettingsValue>& kv)
{
    common::SettingsValue out(common::SettingsValue::VOBJ);
    out.pushKVEnd(kv.first, kv.second);
    os << out.write();
    return os;
}

inline void WriteText(const fs::path& path, const std::string& text)
{
    std::ofstream file;
    file.open(path);
    file << text;
}

BOOST_FIXTURE_TEST_SUITE(settings_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(ReadWrite)
{
    fs::path path = m_args.GetDataDirBase() / "settings.json";

    WriteText(path, R"({
        "string": "string",
        "num": 5,
        "bool": true,
        "null": null
    })");

    std::map<std::string, common::SettingsValue> expected{
        {"string", "string"},
        {"num", 5},
        {"bool", true},
        {"null", {}},
    };

    // Check file read.
    std::map<std::string, common::SettingsValue> values;
    std::vector<std::string> errors;
    BOOST_CHECK(common::ReadSettings(path, values, errors));
    BOOST_CHECK_EQUAL_COLLECTIONS(values.begin(), values.end(), expected.begin(), expected.end());
    BOOST_CHECK(errors.empty());

    // Exercise the writer as well as the reader with the same value types.
    BOOST_REQUIRE(common::WriteSettings(path, expected, errors));
    values.clear();
    BOOST_REQUIRE(common::ReadSettings(path, values, errors));
    BOOST_CHECK_EQUAL_COLLECTIONS(values.begin(), values.end(), expected.begin(), expected.end());
    BOOST_CHECK(errors.empty());

    // Check no errors if file doesn't exist.
    fs::remove(path);
    BOOST_CHECK(common::ReadSettings(path, values, errors));
    BOOST_CHECK(values.empty());
    BOOST_CHECK(errors.empty());

    // Check duplicate keys not allowed and that values returns empty if a duplicate is found.
    WriteText(path, R"({
        "dupe": "string",
        "dupe": "dupe"
    })");
    BOOST_CHECK(!common::ReadSettings(path, values, errors));
    std::vector<std::string> dup_keys = {strprintf("Found duplicate key dupe in settings file %s", fs::PathToString(path))};
    BOOST_CHECK_EQUAL_COLLECTIONS(errors.begin(), errors.end(), dup_keys.begin(), dup_keys.end());
    BOOST_CHECK(values.empty());

    // Check non-kv json files not allowed
    WriteText(path, R"("non-kv")");
    BOOST_CHECK(!common::ReadSettings(path, values, errors));
    std::vector<std::string> non_kv = {strprintf("Found non-object value \"non-kv\" in settings file %s", fs::PathToString(path))};
    BOOST_CHECK_EQUAL_COLLECTIONS(errors.begin(), errors.end(), non_kv.begin(), non_kv.end());

    // Check invalid json not allowed
    WriteText(path, R"(invalid json)");
    BOOST_CHECK(!common::ReadSettings(path, values, errors));
    std::vector<std::string> fail_parse = {strprintf("Settings file %s does not contain valid JSON. This is probably caused by disk corruption or a crash, "
                                                     "and can be fixed by removing the file, which will reset settings to default values.",
                                                     fs::PathToString(path))};
    BOOST_CHECK_EQUAL_COLLECTIONS(errors.begin(), errors.end(), fail_parse.begin(), fail_parse.end());
}

#ifdef __linux__
// /dev/full accepts an open but fails when buffered output is flushed.
BOOST_AUTO_TEST_CASE(WriteFailureReported)
{
    std::vector<std::string> errors;
    BOOST_CHECK(!common::WriteSettings("/dev/full", {{"known", "value"}}, errors));
    BOOST_REQUIRE_EQUAL(errors.size(), 1U);
    BOOST_CHECK(errors[0].find("/dev/full") != std::string::npos);
    BOOST_CHECK(errors[0].find("Unable to open") == std::string::npos);
}

BOOST_AUTO_TEST_CASE(WriteFailureKeepsOldFile)
{
    fs::path path;
    fs::path temp;
    BOOST_REQUIRE(m_args.GetSettingsPath(&path));
    BOOST_REQUIRE(m_args.GetSettingsPath(&temp, /*temp=*/true));
    const std::string original = R"({"known":"original"})";
    WriteText(path, original);
    fs::remove(temp);
    fs::create_symlink("/dev/full", temp);
    m_args.LockSettings([](common::Settings& settings) { settings.rw_settings["known"] = "replacement"; });

    std::vector<std::string> errors;
    BOOST_CHECK(!m_args.WriteSettingsFile(&errors));
    BOOST_REQUIRE_EQUAL(errors.size(), 1U);
    BOOST_CHECK(errors[0].find(fs::PathToString(temp)) != std::string::npos);
    BOOST_CHECK(errors[0].find("Unable to open") == std::string::npos);
    std::ifstream in(path);
    BOOST_CHECK_EQUAL(std::string(std::istreambuf_iterator<char>(in), {}), original);
    fs::remove(temp);
}
#endif

BOOST_AUTO_TEST_CASE(NegationOverridesDefaultSection)
{
    ArgsManager args;
    args.AddArg("-foo", "", ArgsManager::ALLOW_ANY | ArgsManager::NETWORK_ONLY, OptionsCategory::OPTIONS);
    args.SelectConfigNetwork("test");
    args.LockSettings([](common::Settings& settings) {
        settings.ro_config[""]["foo"].emplace_back("1");
        settings.command_line_options["foo"].emplace_back(false);
    });
    BOOST_CHECK(args.GetUnsuitableSectionOnlyArgs().empty());
    args.SelectConfigNetwork("main");
    BOOST_CHECK(args.GetUnsuitableSectionOnlyArgs().empty());

    // A negation alone in the default section is not a default-section setting:
    // it must not turn a previously accepted config into a startup error.
    ArgsManager negated_default;
    negated_default.AddArg("-foo", "", ArgsManager::ALLOW_ANY | ArgsManager::NETWORK_ONLY, OptionsCategory::OPTIONS);
    negated_default.SelectConfigNetwork("test");
    negated_default.LockSettings([](common::Settings& settings) {
        settings.ro_config[""]["foo"].emplace_back(false);
    });
    BOOST_CHECK(negated_default.GetUnsuitableSectionOnlyArgs().empty());
}

// The warning predicate, asked directly: a default-section value counts until any
// higher-priority source sets the name, and a negation from that source is an
// explicit override too (S0056-02).
BOOST_AUTO_TEST_CASE(OnlyHasDefaultSectionSettingPerSource)
{
    common::Settings base;
    base.ro_config[""]["foo"].emplace_back("1");
    BOOST_CHECK(common::OnlyHasDefaultSectionSetting(base, "test", "foo"));

    for (const bool negate : {true, false}) {
        const common::SettingsValue value = negate ? common::SettingsValue{false} : common::SettingsValue{"2"};

        common::Settings forced{base};
        forced.forced_settings["foo"] = value;
        BOOST_CHECK_MESSAGE(!common::OnlyHasDefaultSectionSetting(forced, "test", "foo"), "forced, negate=" << negate);

        common::Settings command_line{base};
        command_line.command_line_options["foo"].push_back(value);
        BOOST_CHECK_MESSAGE(!common::OnlyHasDefaultSectionSetting(command_line, "test", "foo"), "command line, negate=" << negate);

        common::Settings read_write{base};
        read_write.rw_settings["foo"] = value;
        BOOST_CHECK_MESSAGE(!common::OnlyHasDefaultSectionSetting(read_write, "test", "foo"), "read-write, negate=" << negate);

        common::Settings network_section{base};
        network_section.ro_config["test"]["foo"].push_back(value);
        BOOST_CHECK_MESSAGE(!common::OnlyHasDefaultSectionSetting(network_section, "test", "foo"), "network section, negate=" << negate);

        // Another network's section is not an override for this one.
        common::Settings other_network{base};
        other_network.ro_config["main"]["foo"].push_back(value);
        BOOST_CHECK_MESSAGE(common::OnlyHasDefaultSectionSetting(other_network, "test", "foo"), "other network, negate=" << negate);
    }
}

//! Check settings struct contents against expected json strings.
static void CheckValues(const common::Settings& settings, const std::string& single_val, const std::string& list_val)
{
    common::SettingsValue single_value = GetSetting(settings, "section", "name", false, false);
    common::SettingsValue list_value(common::SettingsValue::VARR);
    for (const auto& item : GetSettingsList(settings, "section", "name", false)) {
        list_value.push_back(item);
    }
    BOOST_CHECK_EQUAL(single_value.write().c_str(), single_val);
    BOOST_CHECK_EQUAL(list_value.write().c_str(), list_val);
};

// Simple settings merge test case.
BOOST_AUTO_TEST_CASE(Simple)
{
    common::Settings settings;
    settings.command_line_options["name"].emplace_back("val1");
    settings.command_line_options["name"].emplace_back("val2");
    settings.ro_config["section"]["name"].emplace_back(2);

    // The last given arg takes precedence when specified via commandline.
    CheckValues(settings, R"("val2")", R"(["val1","val2",2])");

    common::Settings settings2;
    settings2.ro_config["section"]["name"].emplace_back("val2");
    settings2.ro_config["section"]["name"].emplace_back("val3");

    // The last given arg takes precedence when specified via config file.
    CheckValues(settings2, R"("val3")", R"(["val2","val3"])");
}

// Confirm that a high priority setting overrides a lower priority setting even
// if the high priority setting is null. This behavior is useful for a high
// priority setting source to be able to effectively reset any setting back to
// its default value.
BOOST_AUTO_TEST_CASE(NullOverride)
{
    common::Settings settings;
    settings.command_line_options["name"].emplace_back("value");
    BOOST_CHECK_EQUAL(R"("value")", GetSetting(settings, "section", "name", false, false).write().c_str());
    settings.forced_settings["name"] = {};
    BOOST_CHECK_EQUAL(R"(null)", GetSetting(settings, "section", "name", false, false).write().c_str());
}

// Test different ways settings can be merged, and verify results. This test can
// be used to confirm that updates to settings code don't change behavior
// unintentionally.
struct MergeTestingSetup : public BasicTestingSetup {
    //! Max number of actions to sequence together. Can decrease this when
    //! debugging to make test results easier to understand.
    static constexpr int MAX_ACTIONS = 3;

    enum Action { END, SET, NEGATE, SECTION_SET, SECTION_NEGATE };
    using ActionList = Action[MAX_ACTIONS];

    //! Enumerate all possible test configurations.
    template <typename Fn>
    void ForEachMergeSetup(Fn&& fn)
    {
        ActionList arg_actions = {};
        // command_line_options do not have sections. Only iterate over SET and NEGATE
        ForEachNoDup(arg_actions, SET, NEGATE, [&]{
            ActionList conf_actions = {};
            ForEachNoDup(conf_actions, SET, SECTION_NEGATE, [&]{
                for (bool force_set : {false, true}) {
                    for (bool ignore_default_section_config : {false, true}) {
                        fn(arg_actions, conf_actions, force_set, ignore_default_section_config);
                    }
                }
            });
        });
    }
};

// Regression test covering different ways config settings can be merged. The
// test parses and merges settings, representing the results as strings that get
// compared against an expected hash. To debug, the result strings can be dumped
// to a file (see comments below).
BOOST_FIXTURE_TEST_CASE(Merge, MergeTestingSetup)
{
    CHash256 out_sha;
    FILE* out_file = nullptr;
    if (const char* out_path = getenv("SETTINGS_MERGE_TEST_OUT")) {
        out_file = fsbridge::fopen(out_path, "w");
        if (!out_file) throw std::system_error(errno, std::generic_category(), "fopen failed");
    }

    const std::string& network = ChainTypeToString(ChainType::MAIN);
    ForEachMergeSetup([&](const ActionList& arg_actions, const ActionList& conf_actions, bool force_set,
                          bool ignore_default_section_config) {
        std::string desc;
        int value_suffix = 0;
        common::Settings settings;

        const std::string& name = ignore_default_section_config ? "vault" : "server";
        auto push_values = [&](Action action, const char* value_prefix, const std::string& name_prefix,
                               std::vector<common::SettingsValue>& dest) {
            if (action == SET || action == SECTION_SET) {
                for (int i = 0; i < 2; ++i) {
                    dest.emplace_back(value_prefix + ToString(++value_suffix));
                    desc += " " + name_prefix + name + "=" + dest.back().get_str();
                }
            } else if (action == NEGATE || action == SECTION_NEGATE) {
                dest.emplace_back(false);
                desc += " " + name_prefix + "no" + name;
            }
        };

        if (force_set) {
            settings.forced_settings[name] = "forced";
            desc += " " + name + "=forced";
        }
        for (Action arg_action : arg_actions) {
            push_values(arg_action, "a", "-", settings.command_line_options[name]);
        }
        for (Action conf_action : conf_actions) {
            bool use_section = conf_action == SECTION_SET || conf_action == SECTION_NEGATE;
            push_values(conf_action, "c", use_section ? network + "." : "",
                settings.ro_config[use_section ? network : ""][name]);
        }

        desc += " || ";
        desc += GetSetting(settings, network, name, ignore_default_section_config, /*ignore_nonpersistent=*/false).write();
        desc += " |";
        for (const auto& s : GetSettingsList(settings, network, name, ignore_default_section_config)) {
            desc += " ";
            desc += s.write();
        }
        desc += " |";
        if (OnlyHasDefaultSectionSetting(settings, network, name)) desc += " ignored";
        desc += "\n";

        out_sha.Write(MakeUCharSpan(desc));
        if (out_file) {
            BOOST_REQUIRE(fwrite(desc.data(), 1, desc.size(), out_file) == desc.size());
        }
    });

    if (out_file) {
        if (fclose(out_file)) throw std::system_error(errno, std::generic_category(), "fclose failed");
        out_file = nullptr;
    }

    unsigned char out_sha_bytes[CSHA256::OUTPUT_SIZE];
    out_sha.Finalize(out_sha_bytes);
    std::string out_sha_hex = HexStr(out_sha_bytes);

    // If check below fails, should manually dump the results with:
    //
    //   SETTINGS_MERGE_TEST_OUT=results.txt ./test_quicksilver --run_test=settings_tests/Merge
    //
    // And verify diff against previous results to make sure the changes are expected.
    //
    // Results file is formatted like:
    //
    //   <input> || GetSetting() | GetSettingsList() | OnlyHasDefaultSectionSetting()
    BOOST_CHECK_EQUAL(out_sha_hex, "6d6d2f7fb46d0944ddb3f0eb3b52c36ff1dd5fe45d905c70956a92b8fc8bfdf8");
}

BOOST_AUTO_TEST_SUITE_END()
