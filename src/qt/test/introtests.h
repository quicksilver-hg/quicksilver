// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef QUICKSILVER_QT_TEST_INTROTESTS_H
#define QUICKSILVER_QT_TEST_INTROTESTS_H

#include <QObject>
#include <QTest>

/** Tests for the first screen a new desktop user ever sees. */
class IntroTests : public QObject
{
    Q_OBJECT

private Q_SLOTS:
    void explanationLeavesNoPlaceholderAndNoInheritedYear();
    void explanationDoesNotPromiseADownloadOfHistoryThatMayNotExist();
    void pruneSuffixReadsGrammaticallyWithNoCatalogue();
    void freeSpaceLabelReadsGrammaticallyWithNoCatalogue();
    void freeSpaceStatusCodesAreOkThenError();
    void datadirExistenceIsNotTheFirstRunQuestion();
    void chainDataIsFoundUnderTheNetworkSubdirectoryOnly();
    void pruneChoiceIsWithheldFromADataDirThatAlreadyHoldsAChain();
    void pruneChoiceWaitsForTheLatestDirectoryCheck();
    void vaultFolderFailureDoesNotRejectNewDataDirectory();
    void freeSpaceCautionNamesTheFullChainOnlyWhenThatIsTheRequirement();
    void pathUnderAnUnsearchableDirectoryIsReportedNotThrown();
    void chainSetOnlyInTheConfigFileSelectsTheProbedNetwork();
    void firstRunQuestionComesFromTheSavedDataDirSetting();
    void overridesReopenTheDialogOnASetUpDesktop();
    void acceptSavesTheFolderAndClearsTheResetRequest();
    void pruneArgumentLocksTheChoiceAndNothingIsWritten();
    void consensusChoiceNeededTable();
    void developerNetworkFirstVisitShowsIntro();
    void consensusBoxUntickedByDefault();
    void folderLockedOnDeveloperNetwork();
    void signedStringsVerbatim();
};

#endif // QUICKSILVER_QT_TEST_INTROTESTS_H
