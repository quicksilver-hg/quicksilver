// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <qt/torsetupadvice.h>

#include <netbase.h>
#include <qt/benchpanel.h>

#include <QFrame>
#include <QLabel>
#include <QString>
#include <QVariant>
#include <QVBoxLayout>

TorSetupAdvice::TorSetupAdvice(QWidget* parent)
    : QWidget(parent)
{
    setObjectName(QStringLiteral("torSetupAdvice"));
    auto* root = new QVBoxLayout(this);
    root->setContentsMargins(0, 0, 0, 0);

    const BenchPanel::Parts tor = BenchPanel::Make(QStringLiteral("torSetupPanel"), tr("Tor setup"), this);
    m_panel = tor.frame;
    QFrame* tor_group = m_panel;
    QVBoxLayout* tor_layout = tor.body;

    // Platform-conditional, and it has to be: /etc/tor/torrc, Debian packaging and Unix
    // service groups do not exist on Windows, so the Linux text was not merely unhelpful
    // there -- it was the only in-app route to the one transport that reaches the fixed
    // seed, described in terms of files the reader does not have.
    m_warning = new QLabel(
#ifdef Q_OS_WIN
        tr("Installing Tor does not finish setup. Tor leaves its control port disabled by default, and Quicksilver must be told which SOCKS5 proxy reaches onion peers."),
#else
        tr("Installing Tor does not finish setup. Stock Debian and Ubuntu packages normally leave the control port disabled, and Quicksilver must be told which SOCKS5 proxy reaches onion peers."),
#endif
        tor_group);
    m_warning->setObjectName(QStringLiteral("torSetupWarning"));
    m_warning->setProperty("class", QStringLiteral("benchNote"));
    m_warning->setWordWrap(true);
    tor_layout->addWidget(m_warning);

    m_steps = new QLabel(
#ifdef Q_OS_WIN
        tr("1. Install the Tor Expert Bundle and run tor.exe under the same Windows account as Quicksilver, so the authentication cookie is readable.\n"
           "2. In that Tor's torrc (the Expert Bundle keeps one at Data\\Tor\\torrc inside the folder you unpacked) enable ControlPort 9051 and CookieAuthentication 1; then restart tor.exe.\n"
           "3. Above, enable the separate Tor SOCKS5 proxy at 127.0.0.1:9050 (the -onion setting), then restart Quicksilver. Tor Browser can be used instead, but its proxy is on 127.0.0.1:9150. See doc/tor.md for exact checks."),
#else
        tr("1. In /etc/tor/torrc enable ControlPort 9051, CookieAuthentication 1, and CookieAuthFileGroupReadable 1; then restart Tor.\n"
           "2. Above, enable the separate Tor SOCKS5 proxy at 127.0.0.1:9050 (the -onion setting), then restart Quicksilver.\n"
           "3. If cookie authentication is denied, give the Quicksilver user read access through the Tor service group. See doc/tor.md for exact checks."),
#endif
        tor_group);
    m_steps->setObjectName(QStringLiteral("torSetupSteps"));
    m_steps->setProperty("class", QStringLiteral("benchNote"));
    m_steps->setWordWrap(true);
    m_steps->setTextInteractionFlags(Qt::TextSelectableByMouse);
    tor_layout->addWidget(m_steps);
    // Not "Quicksilver's Tor": the proxy may equally be one the operator configured with
    // -onion or -proxy, and claiming ownership of someone else's Tor would be a new lie
    // in place of the one this removes.
    m_working = new QLabel(
        tr("A Tor proxy is configured and carrying onion addresses. No manual setup is needed. On the desktop this is normally the Tor that Quicksilver starts and supervises itself."),
        tor_group);
    m_working->setObjectName(QStringLiteral("torSetupWorking"));
    m_working->setProperty("class", QStringLiteral("benchNote"));
    m_working->setWordWrap(true);
    tor_layout->addWidget(m_working);
    root->addWidget(tor_group);
    applyTorSetupAdvice(OnionProxyConfigured());
}

bool TorSetupAdvice::OnionProxyConfigured()
{
    Proxy proxy;
    return GetProxy(NET_ONION, proxy);
}

void TorSetupAdvice::applyTorSetupAdvice(bool onion_proxy_configured)
{
    m_warning->setVisible(!onion_proxy_configured);
    m_steps->setVisible(!onion_proxy_configured);
    m_working->setVisible(onion_proxy_configured);
}
