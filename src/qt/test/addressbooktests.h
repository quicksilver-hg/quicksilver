// Copyright (c) 2018-2020 The Bitcoin Core developers
// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef QUICKSILVER_QT_TEST_ADDRESSBOOKTESTS_H
#define QUICKSILVER_QT_TEST_ADDRESSBOOKTESTS_H

#include <QObject>
#include <QTest>

namespace interfaces {
class Node;
} // namespace interfaces

class AddressBookTests : public QObject
{
public:
    explicit AddressBookTests(interfaces::Node& node) : m_node(node) {}
    interfaces::Node& m_node;

    Q_OBJECT

private Q_SLOTS:
    void addressBookTests();
    void newSendingAddressDoesNotNestEventLoop();
    void exportDoesNotNestEventLoop();
    void csvExportNeutralisesFormulasAndWritesUtf8();
    void validatedLineEditChecksTextHoweverSet();
};

#endif // QUICKSILVER_QT_TEST_ADDRESSBOOKTESTS_H
