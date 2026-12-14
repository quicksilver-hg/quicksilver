// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef QUICKSILVER_QT_TORSETUPADVICE_H
#define QUICKSILVER_QT_TORSETUPADVICE_H

#include <QWidget>

QT_BEGIN_NAMESPACE
class QFrame;
class QLabel;
QT_END_NAMESPACE

//! The manual Tor recipe, in Settings > Options > Network beside the Tor proxy
//! fields its steps name (F-722). It used to head the Network page.
class TorSetupAdvice : public QWidget
{
    Q_OBJECT

public:
    explicit TorSetupAdvice(QWidget* parent = nullptr);

    //! True when a proxy that can carry onion addresses is configured (-onion, or
    //! -proxy standing in for it), read from the running netbase state.
    static bool OnionProxyConfigured();

public Q_SLOTS:
    //! Show the manual Tor recipe only when there is no onion proxy to use. The fact is
    //! a parameter rather than a read of netbase because SetProxy() refuses an invalid
    //! Proxy: a test that installed one could never remove it, and would silently change
    //! the answer for every case that ran after it in the same binary.
    void applyTorSetupAdvice(bool onion_proxy_configured);

private:
    QFrame* m_panel{nullptr};
    QLabel* m_warning{nullptr};
    QLabel* m_steps{nullptr};
    QLabel* m_working{nullptr};
};

#endif // QUICKSILVER_QT_TORSETUPADVICE_H
