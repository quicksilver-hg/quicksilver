// Copyright (c) 2009-2015 The Bitcoin Core developers
// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef QUICKSILVER_QT_TEST_URITESTS_H
#define QUICKSILVER_QT_TEST_URITESTS_H

#include <QObject>
#include <QTest>

class URITests : public QObject
{
    Q_OBJECT

private Q_SLOTS:
    void uriTests();
    void uriLabelAndMessageDropControlAndBidi();
};

#endif // QUICKSILVER_QT_TEST_URITESTS_H
