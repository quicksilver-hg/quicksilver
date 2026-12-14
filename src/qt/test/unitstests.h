// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef QUICKSILVER_QT_TEST_UNITSTESTS_H
#define QUICKSILVER_QT_TEST_UNITSTESTS_H

#include <QObject>
#include <QTest>

class UnitsTests : public QObject
{
    Q_OBJECT

private Q_SLOTS:
    void formatGroupsThousandsWithCommas();
    void formatNeverStaysSeparatorFree();
    void parseAcceptsWholeThousandsGroupsAndSpaces();
    void amountFieldKeepsAnIncompleteGroup();
    void copiedAmountCarriesTheUnitAndPastesBack();
    void commaKeyTypesAComma();
    void formatRoundTripsThroughParse();
    void htmlAmountKeepsNowrapWithoutAThinSpace();
    void displaySuffixFollowsTheValueWithNoSpace();
    void htmlColoursTheUnitApartFromTheDigits();
    void namesStayTheCodes();
    void cinnabarGlyphUsesTheBundledFace();
    void unitGlyphCmapHasWindowsBmpEncoding();
    void failedFontLoadsChangeNothing();
    void amountFieldUnitChangeSignalsAClearedValue();
    void parseRefusesALeadingZeroGroup();
    void parseRefusesASignOrABareDot();
    void privacyFormattersShowANegativeWithoutAborting();
    void formatNegatesInt64MinAndSignsBesideTheDigits();
    void justifiedColumnHoldsMaxMoney();
};

#endif // QUICKSILVER_QT_TEST_UNITSTESTS_H
