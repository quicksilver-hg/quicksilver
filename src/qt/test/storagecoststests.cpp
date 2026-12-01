// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <qt/test/storagecoststests.h>

#include <kernel/chainparams.h>
#include <qt/consensusreviewpage.h>
#include <qt/desktoplaunchpage.h>
#include <qt/intro.h>

#include <QCheckBox>
#include <QLabel>
#include <QString>

#include <memory>
#include <utility>

namespace {
//! The mainnet and publictest figures from chainparams.cpp, injected directly so these
//! assertions hold at the numbers a real user sees. The Qt suite selects sandbox, where
//! both sizes are zero, so reading them from Params() here would assert nothing.
//! F-601 (owner, 2026-11-12): 1 / 1 GB, an estimate from the measured chain plus a
//! margin, replacing the 128 / 26 GB full-traffic capacity figures.
constexpr uint64_t BLOCKCHAIN_SIZE_GB{1};
constexpr uint64_t CHAIN_STATE_SIZE_GB{1};

//! F-720 (owner-signed 2026-11-30). S5 is Home's Node panel with consensus off: what
//! the vault lacks, no cost. S7 is the cost page, which alone holds the cost. They
//! replace B2/B2z/B3 and C1-C8, which these tests pinned before (F-611's vault
//! sentence, F-705's "full chain is kept by default", F-601's "a year" figures).
//! Written out rather than computed: a test that repeats the implementation's
//! arithmetic is not an oracle. If chainparams moves, these must fail and be re-read.
const QString HOME_OFF_COPY{QStringLiteral("Consensus is off. The vault keeps your keys and addresses but can't see incoming payments or send.")};
const QString REVIEW_LEAD{QStringLiteral("Consensus verifies the blockchain on this computer and stays online in the background to sync with peers. The vault needs it to see incoming payments and to send; keys and addresses work without it. ")};
//! F-705 as S7 says it: the full chain is the default and pruning the option, at the
//! 4 GB target (owner, 2026-11-22: 3 GB is below the 2,956 MiB block-file floor).
const QString FULL_CHAIN_DEFAULT{QStringLiteral("The full blockchain is kept unless you turn on pruning, which caps block data at 4 GB.")};
const QString REVIEW_MEASURED_COPY{REVIEW_LEAD + QStringLiteral("Storage: about 2 GB in the first year (1 GB of block data and 1 GB of chain state), growing after that. ") + FULL_CHAIN_DEFAULT};
//! S7 with no published estimate (sandbox): S4's sentence in place of the storage one.
const QString UNMEASURED_COPY{REVIEW_LEAD + QStringLiteral("This network has no published storage estimate. ") + FULL_CHAIN_DEFAULT};

//! At 1 / 1 the block-data and chain-state figures are the same number, so the real
//! figures cannot show that each argument lands in its own place. Distinct figures can,
//! and they must differ from the 4 GB default prune limit too (F-703), or a match could
//! come from the wrong argument.
constexpr uint64_t DISTINCT_BLOCKCHAIN_GB{6};
constexpr uint64_t DISTINCT_CHAIN_STATE_GB{5};
const QString DISTINCT_SPLIT{QStringLiteral("about 11 GB in the first year (6 GB of block data and 5 GB of chain state), growing after that.")};

QString ReviewText(const ConsensusReviewPage& page)
{
    const auto* intro = page.findChild<QLabel*>(QStringLiteral("consensusReviewIntro"));
    return intro ? intro->text() : QStringLiteral("missing consensusReviewIntro");
}

QString HomeText(const DesktopLaunchPage& page)
{
    const auto* copy = page.findChild<QLabel*>(QStringLiteral("desktopLaunchCostCopy"));
    return copy ? copy->text() : QStringLiteral("missing desktopLaunchCostCopy");
}

QString IntroText(int64_t blockchain_gb, int64_t chain_state_gb)
{
    Intro intro(nullptr, blockchain_gb, chain_state_gb);
    const auto* label = intro.findChild<QLabel*>(QStringLiteral("sizeWarningLabel"));
    return label ? label->text() : QStringLiteral("missing sizeWarningLabel");
}
} // namespace

void StorageCostsTests::launchPageUsesUnmeasuredNetworkCopy()
{
    DesktopLaunchPage page(BLOCKCHAIN_SIZE_GB, CHAIN_STATE_SIZE_GB, nullptr);
    QCOMPARE(HomeText(page), HOME_OFF_COPY);
}

void StorageCostsTests::consensusReviewUsesUnmeasuredNetworkCopy()
{
    ConsensusReviewPage page(0, 0, nullptr);
    QCOMPARE(ReviewText(page), UNMEASURED_COPY);
    QVERIFY(!ReviewText(page).contains(QStringLiteral("0 GB")));
}

//! F-126: Home hardcoded "152 GB per year" while the intro dialog next door derived 154
//! from the same two chainparams values. Since F-720 Home quotes no figure at all and
//! opens the cost page, so it cannot disagree with it. See doc/design/chain-storage.md.
void StorageCostsTests::launchPageLeavesTheCostToTheCostPage()
{
    DesktopLaunchPage page(BLOCKCHAIN_SIZE_GB, CHAIN_STATE_SIZE_GB, nullptr);
    const QString text = HomeText(page);
    QCOMPARE(text, HOME_OFF_COPY);
    QVERIFY(!text.contains(QStringLiteral("GB")));
    QVERIFY(!text.contains(QStringLiteral("152")));
}

void StorageCostsTests::consensusReviewQuotesTheDerivedArchivalTotal()
{
    // The injected figures are the ones main and publictest publish.
    for (const auto& params : {CChainParams::Main(), CChainParams::PublicTest()}) {
        QCOMPARE(params->AssumedBlockchainSize(), BLOCKCHAIN_SIZE_GB);
        QCOMPARE(params->AssumedChainStateSize(), CHAIN_STATE_SIZE_GB);
    }
    ConsensusReviewPage page(BLOCKCHAIN_SIZE_GB, CHAIN_STATE_SIZE_GB, nullptr);
    const QString text = ReviewText(page);
    QCOMPARE(text, REVIEW_MEASURED_COPY);
    QVERIFY(!text.contains(QStringLiteral("152")));

    ConsensusReviewPage distinct(DISTINCT_BLOCKCHAIN_GB, DISTINCT_CHAIN_STATE_GB, nullptr);
    QVERIFY(ReviewText(distinct).contains(DISTINCT_SPLIT));
}

//! The defect was never one wrong number -- it was adjacent screens disagreeing about the
//! same quantity. This is the assertion that would have caught it.
void StorageCostsTests::bothScreensAgreeWithIntroOnTheArchivalTotal()
{
    // Distinct injected figures: at the real 1 / 1 the total is 2 GB, the same number as
    // the old 2 GB default prune limit, so a match could come from the wrong figure.
    ConsensusReviewPage review(DISTINCT_BLOCKCHAIN_GB, DISTINCT_CHAIN_STATE_GB, nullptr);
    Intro intro(nullptr, DISTINCT_BLOCKCHAIN_GB, DISTINCT_CHAIN_STATE_GB);
    // The intro's storage sentence quotes the full chain's first year whether or not the
    // prune box is ticked; unticked here pins the default anyway (F-705).
    QCheckBox* prune = intro.findChild<QCheckBox*>(QStringLiteral("prune"));
    QVERIFY(prune);
    prune->setChecked(false);
    QLabel* intro_storage = intro.findChild<QLabel*>(QStringLiteral("sizeWarningLabel"));
    QVERIFY(intro_storage);

    QVERIFY(ReviewText(review).contains(DISTINCT_SPLIT));
    QVERIFY(intro_storage->text().contains(DISTINCT_SPLIT));
    // Home quotes no figure to disagree with (F-720).
    QVERIFY(!HomeText(DesktopLaunchPage(BLOCKCHAIN_SIZE_GB, CHAIN_STATE_SIZE_GB, nullptr)).contains(QStringLiteral("GB")));
}

//! F-705: the storage text names the full chain as the default and pruning as the
//! option, and never calls pruning the default. Since F-720 the cost page alone says
//! it, at both kinds of figures.
void StorageCostsTests::storageCopyNamesTheFullChainAsTheDefault()
{
    for (const auto& [blockchain_gb, chain_state_gb] : {std::pair<uint64_t, uint64_t>{0, 0}, {BLOCKCHAIN_SIZE_GB, CHAIN_STATE_SIZE_GB}}) {
        ConsensusReviewPage review(blockchain_gb, chain_state_gb, nullptr);
        const QString text = ReviewText(review);
        QVERIFY2(text.contains(QStringLiteral("The full blockchain is kept unless you turn on pruning")), qPrintable(text));
        QVERIFY2(!text.contains(QStringLiteral("Default pruning"), Qt::CaseInsensitive), qPrintable(text));
        QVERIFY2(!text.contains(QStringLiteral("records up to")), qPrintable(text));
    }
}

//! F-611: what the vault needs consensus for, the same on every chain. The "Vault
//! requirement" row is folded into S7's paragraph (F-720).
void StorageCostsTests::consensusReviewVaultRequirementSaysWhatTheVaultNeedsConsensusFor()
{
    for (const auto& [blockchain_gb, chain_state_gb] : {std::pair<uint64_t, uint64_t>{0, 0}, {BLOCKCHAIN_SIZE_GB, CHAIN_STATE_SIZE_GB}}) {
        ConsensusReviewPage page(blockchain_gb, chain_state_gb, nullptr);
        QVERIFY(ReviewText(page).startsWith(REVIEW_LEAD));
    }
    QCOMPARE(HomeText(DesktopLaunchPage(BLOCKCHAIN_SIZE_GB, CHAIN_STATE_SIZE_GB, nullptr)), HOME_OFF_COPY);
}

//! F-720: for each network, at its own published figures, the intro and the cost page
//! give one sum, and Home none. Sandbox publishes no estimate: every surface uses the
//! no-estimate form, and none says "0 GB".
void StorageCostsTests::everySurfaceGivesOneSumPerNetwork()
{
    const auto main_params{CChainParams::Main()};
    const auto publictest_params{CChainParams::PublicTest()};
    const auto sandbox_params{CChainParams::Sandbox({})};
    for (const CChainParams* params : {main_params.get(), publictest_params.get()}) {
        const uint64_t block{params->AssumedBlockchainSize()};
        const uint64_t state{params->AssumedChainStateSize()};
        const QString sum{QStringLiteral("about %1 GB in the first year (%2 GB of block data and %3 GB of chain state), growing after that.")
                              .arg(block + state).arg(block).arg(state)};
        ConsensusReviewPage review(block, state, nullptr);
        QVERIFY2(IntroText(block, state).contains(sum), qPrintable(IntroText(block, state)));
        QVERIFY2(ReviewText(review).contains(sum), qPrintable(ReviewText(review)));
        // Two GB at 1 + 1: the arithmetic in the sentence above is checked against a literal.
        QVERIFY(ReviewText(review).contains(QStringLiteral("about 2 GB in the first year")));
    }
    QCOMPARE(sandbox_params->AssumedBlockchainSize(), uint64_t{0});
    QCOMPARE(sandbox_params->AssumedChainStateSize(), uint64_t{0});
    ConsensusReviewPage review(sandbox_params->AssumedBlockchainSize(), sandbox_params->AssumedChainStateSize(), nullptr);
    const QString sandbox_intro{IntroText(sandbox_params->AssumedBlockchainSize(), sandbox_params->AssumedChainStateSize())};
    const QString no_estimate{QStringLiteral("This network has no published storage estimate.")};
    for (const QString& text : {sandbox_intro, ReviewText(review)}) {
        QVERIFY2(text.contains(no_estimate), qPrintable(text));
        QVERIFY2(!text.contains(QStringLiteral("0 GB")), qPrintable(text));
        QVERIFY2(!text.contains(QStringLiteral("first year")), qPrintable(text));
    }
    QVERIFY(!HomeText(DesktopLaunchPage(BLOCKCHAIN_SIZE_GB, CHAIN_STATE_SIZE_GB, nullptr)).contains(QStringLiteral("GB")));
}
