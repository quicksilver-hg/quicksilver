// Copyright (c) 2011-2022 The Bitcoin Core developers
// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <quicksilver-build-config.h> // IWYU pragma: keep

#include <qt/optionsdialog.h>
#include <qt/benchpanel.h>
#include <qt/forms/ui_optionsdialog.h>

#include <qt/quicksilverunits.h>
#include <qt/clientmodel.h>
#include <qt/guiconstants.h>
#include <qt/guiutil.h>
#include <qt/gpudevicelist.h>
#include <qt/gpusituation.h>
#include <qt/optionsmodel.h>
#include <qt/torsetupadvice.h>
#include <qt/vaultframe.h>

#include <chainparams.h>
#include <common/args.h>
#include <common/system.h>
#include <interfaces/node.h>
#include <netbase.h>
#include <node/caches.h>
#include <node/chainstatemanager_args.h>
#include <util/strencodings.h>

#include <algorithm>
#include <chrono>
#include <utility>

#include <QApplication>
#include <QCheckBox>
#include <QGuiApplication>
#include <QScreen>
#include <QScrollArea>
#include <QScrollBar>
#include <QSignalBlocker>
#include <QShowEvent>
#include <QSizePolicy>
#include <QDataWidgetMapper>
#include <QFileInfo>
#include <QFrame>
#include <QIntValidator>
#include <QLabel>
#include <QLocale>
#include <QMessageBox>
#include <QPointer>
#include <QProcess>
#include <QPushButton>
#include <QRadioButton>
#include <QSettings>
#include <QSystemTrayIcon>
#include <QTimer>
#include <QVBoxLayout>

namespace {
QStringList ShippedUiLanguages()
{
    // F-286 hook: add a language code here when its application catalogue
    // ships. initTranslations (quicksilver.cpp:198) must then also install the
    // application translator; deliberately, it installs no such translator today.
    return {};
}
} // namespace

namespace {
OptionsDialog::GpuDiscoveryRunner& GpuDiscoveryRunnerOverride()
{
    static OptionsDialog::GpuDiscoveryRunner runner;
    return runner;
}
} // namespace

void OptionsDialog::setGpuDiscoveryRunnerForTesting(GpuDiscoveryRunner runner)
{
    GpuDiscoveryRunnerOverride() = std::move(runner);
}

namespace {
//! The scroll area a tab is laid out in (Hardware, Network), or null.
QScrollArea* TabScrollArea(QWidget* tab)
{
    auto* scroll = tab->findChild<QScrollArea*>(QString(), Qt::FindDirectChildrenOnly);
    return scroll && scroll->widget() ? scroll : nullptr;
}
} // namespace

OptionsDialog::OptionsDialog(QWidget* parent, bool enableVault)
    : QDialog(parent, GUIUtil::dialog_flags | Qt::WindowMaximizeButtonHint),
      ui(new Ui::OptionsDialog)
{
    ui->setupUi(this);
    setProperty("class", QStringLiteral("quicksilverDialog"));
    setMinimumSize(QSize(700, 540));
    // QCheckBox reports these multi-line labels as wider than the dialog.
    // setMinimumSize above then resizes to 700x540 and marks that as the user's
    // size, so showing the dialog does not grow it, and the layout crushes
    // the checkbox into what is left. Take the dialog's width, keep
    // the height of the lines, and let the scroll area move when a short screen
    // cannot show them all.
    for (QCheckBox* box : {ui->allowCpuBlockMining}) {
        QSizePolicy policy = box->sizePolicy();
        policy.setHorizontalPolicy(QSizePolicy::Ignored);
        policy.setVerticalPolicy(QSizePolicy::Fixed);
        box->setSizePolicy(policy);
        box->setFixedHeight(box->sizeHint().height());
    }
    ui->verticalLayout->setContentsMargins(18, 16, 18, 18);
    ui->verticalLayout->setSpacing(12);
    ui->tabWidget->setDocumentMode(true);

    const auto panel = BenchPanel::Make(QStringLiteral("optionsPanel"), tr("Options"), this);
    panel.frame->setSizePolicy(QSizePolicy::Preferred, QSizePolicy::Expanding);
    ui->verticalLayout->removeWidget(ui->tabWidget);
    panel.body->addWidget(ui->tabWidget, 1);
    ui->verticalLayout->insertWidget(0, panel.frame, 1);
    for (QLabel* label : ui->tabWidget->findChildren<QLabel*>()) {
        label->setProperty("class", QStringLiteral("benchKey"));
    }
    for (QPushButton* button : findChildren<QPushButton*>()) {
        button->setProperty("class", QStringLiteral("benchQuiet"));
    }
    // F-722: the manual Tor recipe sits under the Tor proxy row its steps name, above
    // the tab's closing spacer. It is added after the pass above, so its sentences keep
    // the note style rather than the key labels'.
    m_tor_setup_advice = new TorSetupAdvice(ui->tabNetwork);
    ui->verticalLayout_Network->insertWidget(ui->verticalLayout_Network->count() - 1, m_tor_setup_advice);

    /* Main elements init */
    ui->databaseCache->setRange(MIN_DB_CACHE >> 20, std::numeric_limits<int>::max());
    ui->threadsScriptVerif->setMinimum(-GetNumCores());
    ui->threadsScriptVerif->setMaximum(MAX_SCRIPTCHECK_THREADS);
    ui->pruneWarning->setVisible(false);
    ui->pruneWarning->setStyleSheet("QLabel { color: red; }");

    ui->pruneSize->setEnabled(false);
    connect(ui->prune, &QPushButton::toggled, ui->pruneSize, &QWidget::setEnabled);

    /* Network elements init */
    ui->proxyIp->setEnabled(false);
    ui->proxyPort->setEnabled(false);
    ui->proxyPort->setValidator(new QIntValidator(1, 65535, this));

    ui->proxyIpTor->setEnabled(false);
    ui->proxyPortTor->setEnabled(false);
    ui->proxyPortTor->setValidator(new QIntValidator(1, 65535, this));

    // QValidatedLineEdit::setEnabled hides QWidget::setEnabled without overriding it,
    // so call it by name: disabling clears a stale invalid mark and enabling rechecks
    // the text (S0230-B-02, S0239-B-01).
    connect(ui->connectSocks, &QPushButton::toggled, this, [this](bool on) { ui->proxyIp->setEnabled(on); });
    connect(ui->connectSocks, &QPushButton::toggled, ui->proxyPort, &QWidget::setEnabled);
    connect(ui->connectSocks, &QPushButton::toggled, this, &OptionsDialog::updateProxyValidationState);

    connect(ui->connectSocksTor, &QPushButton::toggled, this, [this](bool on) { ui->proxyIpTor->setEnabled(on); });
    connect(ui->connectSocksTor, &QPushButton::toggled, ui->proxyPortTor, &QWidget::setEnabled);
    connect(ui->connectSocksTor, &QPushButton::toggled, this, &OptionsDialog::updateProxyValidationState);
    connect(ui->gpuSolverBrowseButton, &QPushButton::clicked, this, &OptionsDialog::chooseGpuSolverPath);
    m_gpu_device_list = new GpuDeviceList(this);
    m_gpu_device_list->setObjectName(QStringLiteral("gpuDeviceList"));
    ui->gpuDeviceListLayout->addWidget(m_gpu_device_list);
    m_gpu_choice_hint = new QLabel(tr("Select a graphics card, or choose Automatic or Processor only."), this);
    m_gpu_choice_hint->setWordWrap(true);
    m_gpu_choice_hint->hide();
    ui->gpuDeviceListLayout->addWidget(m_gpu_choice_hint);
    m_gpu_device_list->setListingState(tr("Looking for graphics cards…"));
    // F-575: the hint asks the reader to deselect a card. populateGpuDevices()
    // shows it once a card is listed.
    ui->gpuCardsHelp->hide();
    // setModel() applies the saved mode with these signals blocked, so only a mode the
    // user picks warns about a restart (S0230-B-01).
    for (QRadioButton* radio : {ui->gpuModeAutomatic, ui->gpuModeChoose, ui->gpuModeCpu}) {
        connect(radio, &QRadioButton::toggled, this, [this](bool checked) {
            updateGpuMode();
            if (checked) showRestartWarning();
        });
    }
    connect(m_gpu_device_list, &GpuDeviceList::changed, this, [this] {
        updateOkButtonState();
        showRestartWarning();
    });
    auto* mining_status_timer = new QTimer(this);
    mining_status_timer->setInterval(1000);
    connect(mining_status_timer, &QTimer::timeout, this, [this] {
        m_gpu_device_list->setMiningActive(m_client_model && m_client_model->node().miningStatus().active);
    });
    mining_status_timer->start();
    connect(m_gpu_device_list, &GpuDeviceList::integratedChecked, this, [this](const QString& id) {
        auto* box = new QMessageBox(QMessageBox::Question, tr("Use built-in graphics?"),
                                    tr("Your screen may respond slowly while transfers are being prepared."),
                                    QMessageBox::NoButton, this);
        box->setObjectName(QStringLiteral("gpuIntegratedConfirm"));
        auto* use = box->addButton(tr("Use built-in graphics"), QMessageBox::AcceptRole);
        box->addButton(QMessageBox::Cancel);
        connect(box, &QMessageBox::finished, this, [this, box, use, id] {
            if (box->clickedButton() != use) m_gpu_device_list->setChecked(id, false);
        });
        GUIUtil::ShowModalDialogAsynchronously(box);
    });
    const auto& run_discovery_override{GpuDiscoveryRunnerOverride()};
    auto on_discovery{[this](const cuckatoo::GpuDiscovery& discovery) {
        m_gpu_discovery = discovery;
        populateGpuDevices();
        // The listing finishes after the dialog shows, so the opening size did not
        // count the card rows. Grow for them, as far as the screen allows (F-722).
        if (isVisible()) fitToContents(/*grow_only=*/true);
        if (ui->gpuSolverPath->text().trimmed().isEmpty()) validateGpuSolverPath();
    }};
    if (run_discovery_override) {
        run_discovery_override(cuckatoo::kBundledHelperEdgeBits, this, std::move(on_discovery));
    } else {
        gpusituation::RunDiscovery(cuckatoo::kBundledHelperEdgeBits, this, std::move(on_discovery));
    }

    /* remove Vault tab and 3rd party-URL textbox in case of -disablevault */
    if (!enableVault) {
        ui->tabWidget->removeTab(ui->tabWidget->indexOf(ui->tabVault));
        ui->thirdPartyTxUrlsLabel->setVisible(false);
        ui->thirdPartyTxUrls->setVisible(false);
    }

    /* Display elements init */
    ui->quicksilverAtStartup->setToolTip(ui->quicksilverAtStartup->toolTip().arg(CLIENT_NAME));
    ui->quicksilverAtStartup->setText(ui->quicksilverAtStartup->text().arg(CLIENT_NAME));

    ui->openQuicksilverConfButton->setToolTip(ui->openQuicksilverConfButton->toolTip().arg(CLIENT_NAME));

    ui->lang->setToolTip(ui->lang->toolTip().arg(CLIENT_NAME));
    configureLanguageRow(ShippedUiLanguages(), ui->lang, ui->langLabel);
    // The Display rows share one label column, so their fields start together.
    int display_label_width{0};
    for (QLabel* label : {ui->langLabel, ui->unitLabel, ui->thirdPartyTxUrlsLabel}) {
        display_label_width = std::max(display_label_width, label->sizeHint().width());
    }
    for (QLabel* label : {ui->langLabel, ui->unitLabel, ui->thirdPartyTxUrlsLabel}) {
        label->setFixedWidth(display_label_width);
    }
    ui->unit->setModel(new QuicksilverUnits(this));

    /* Widget-to-option mapper */
    mapper = new QDataWidgetMapper(this);
    mapper->setSubmitPolicy(QDataWidgetMapper::ManualSubmit);
    mapper->setOrientation(Qt::Vertical);

    GUIUtil::ItemDelegate* delegate = new GUIUtil::ItemDelegate(mapper);
    connect(delegate, &GUIUtil::ItemDelegate::keyEscapePressed, this, &OptionsDialog::reject);
    mapper->setItemDelegate(delegate);

    /* setup/change UI elements when proxy IPs are invalid/valid */
    // Parented to this dialog, not to `parent`: QValidatedLineEdit::setCheckValidator
    // stores a raw pointer and takes no ownership, so the QObject parent is the only
    // owner. Parenting to `parent` leaked both validators outright whenever the dialog
    // was built parentless, and otherwise accumulated a pair on the parent for every
    // time the user opened Settings. The validators are used only by this dialog's own
    // line edits, so this dialog is the right owner.
    ui->proxyIp->setCheckValidator(new ProxyAddressValidator(this));
    ui->proxyIpTor->setCheckValidator(new ProxyAddressValidator(this));
    connect(ui->proxyIp, &QValidatedLineEdit::validationDidChange, this, &OptionsDialog::updateProxyValidationState);
    connect(ui->proxyIpTor, &QValidatedLineEdit::validationDidChange, this, &OptionsDialog::updateProxyValidationState);
    connect(ui->proxyPort, &QLineEdit::textChanged, this, &OptionsDialog::updateProxyValidationState);
    connect(ui->proxyPortTor, &QLineEdit::textChanged, this, &OptionsDialog::updateProxyValidationState);

    if (!QSystemTrayIcon::isSystemTrayAvailable()) {
        ui->showTrayIcon->setChecked(false);
        ui->showTrayIcon->setEnabled(false);
        ui->minimizeToTray->setChecked(false);
        ui->minimizeToTray->setEnabled(false);
    }


    GUIUtil::handleCloseWindowShortcut(this);
    ui->runConsensus->setChecked(savedConsensusEnabled());
}

OptionsDialog::~OptionsDialog()
{
    stopGpuSolverProbe();
    delete ui;
}

void OptionsDialog::setClientModel(ClientModel* client_model)
{
    m_client_model = client_model;
    m_gpu_device_list->setMiningActive(m_client_model && m_client_model->node().miningStatus().active);
}

bool OptionsDialog::savedConsensusEnabled() const
{
    return QSettings().value(QLatin1String(CONSENSUS_ENABLED_SETTING), false).toBool();
}

void OptionsDialog::setConsensusRunning(bool running)
{
    m_consensus_running = running;
}

void OptionsDialog::applyConsensusChoice()
{
    const bool saved = savedConsensusEnabled();
    const bool want = ui->runConsensus->isChecked();
    if (want == saved) return;
    // Turning consensus on goes through the review page. Continue writes the setting.
    if (want && !m_consensus_running) {
        m_consensus_opt_in = true;
        return;
    }
    // Untick, or tick back on while consensus is still running: the saved setting
    // only. The live node is left as it is.
    QSettings().setValue(QLatin1String(CONSENSUS_ENABLED_SETTING), want);
    if (!want && m_consensus_running) {
        showRestartWarning(true);
    } else if (want) {
        clearStatusLabel();
    }
}

void OptionsDialog::setModel(OptionsModel *_model)
{
    this->model = _model;

    if(_model)
    {
        /* check if client restart is needed and show persistent message */
        if (_model->isRestartRequired())
            showRestartWarning(true);

        // Prune values are in GB to be consistent with intro.cpp
        ui->pruneSize->setRange(OptionsModel::MinPruneTargetGB(), std::numeric_limits<int>::max());

        QString strLabel = _model->getOverriddenByCommandLine();
        if (strLabel.isEmpty())
            strLabel = tr("none");
        ui->overriddenByCommandLineLabel->setText(strLabel);

        mapper->setModel(_model);
        m_gpu_solver_command_line = _model->node().isSettingIgnored("cuckatoosolver");
        setMapper();
        mapper->toFirst();
        // The mapper writes the proxy hosts through QLineEdit's text property, which
        // skips QValidatedLineEdit::setText and its check, so check them here (S0239-B-02).
        ui->proxyIp->setText(ui->proxyIp->text());
        ui->proxyIpTor->setText(ui->proxyIpTor->text());
        if (m_gpu_solver_command_line) {
            ui->gpuSolverPath->setText(QString::fromStdString(gArgs.GetArg("-cuckatoosolver", "")));
            ui->gpuSolverPath->setReadOnly(true);
            ui->gpuSolverPath->setToolTip(tr("Set by -cuckatoosolver on the command line."));
            ui->gpuSolverBrowseButton->setEnabled(false);
        }

        const QStringList devices{_model->getOption(OptionsModel::GpuDevices).toStringList()};
        // Compare without QList::operator==. MSVC's checked iterator deprecates
        // inside that operator, and WERROR turns it into C4996 (F-490).
        const bool cpu_only{devices.size() == 1 && devices.front() == QStringLiteral("cpu")};
        {
            const QSignalBlocker block_automatic{ui->gpuModeAutomatic};
            const QSignalBlocker block_cpu{ui->gpuModeCpu};
            const QSignalBlocker block_choose{ui->gpuModeChoose};
            ui->gpuModeAutomatic->setChecked(devices.isEmpty());
            ui->gpuModeCpu->setChecked(cpu_only);
            ui->gpuModeChoose->setChecked(!devices.isEmpty() && !cpu_only);
        }
        populateGpuDevices();
        updateGpuMode();


        updateDefaultProxyNets();
    }

    /* warn when one of the following settings changes by user action (placed here so init via mapper doesn't trigger them) */

    /* Main */
    connect(ui->prune, &QCheckBox::clicked, this, &OptionsDialog::showRestartWarning);
    connect(ui->prune, &QCheckBox::clicked, this, &OptionsDialog::togglePruneWarning);
    connect(ui->pruneSize, qOverload<int>(&QSpinBox::valueChanged), this, &OptionsDialog::showRestartWarning);
    connect(ui->databaseCache, qOverload<int>(&QSpinBox::valueChanged), this, &OptionsDialog::showRestartWarning);
    connect(ui->gpuSolverPath, &QLineEdit::textChanged, this, [this] {
        showRestartWarning();
        validateGpuSolverPath();
    });
    connect(ui->threadsScriptVerif, qOverload<int>(&QSpinBox::valueChanged), this, &OptionsDialog::showRestartWarning);
    /* Vault */
    connect(ui->spendZeroConfChange, &QCheckBox::clicked, this, &OptionsDialog::showRestartWarning);
    /* Network */
    // The restart note is visible while the dialog is still open. Saving
    // stays on OK. Consensus off has nothing to restart; the review page follows.
    connect(ui->runConsensus, &QCheckBox::clicked, this, [this](bool checked) {
        if (!m_consensus_running) return;
        if (checked) {
            clearStatusLabel();
        } else {
            showRestartWarning(true);
        }
    });
    connect(ui->allowIncoming, &QCheckBox::clicked, this, &OptionsDialog::showRestartWarning);
    connect(ui->enableServer, &QCheckBox::clicked, this, &OptionsDialog::showRestartWarning);
    connect(ui->connectSocks, &QCheckBox::clicked, this, &OptionsDialog::showRestartWarning);
    connect(ui->connectSocksTor, &QCheckBox::clicked, this, &OptionsDialog::showRestartWarning);
    /* Display */
    if (!ui->lang->isHidden()) {
        connect(ui->lang, qOverload<>(&QValueComboBox::valueChanged), [this]{ showRestartWarning(); });
    }
    connect(ui->thirdPartyTxUrls, &QLineEdit::textChanged, [this]{ showRestartWarning(); });
    validateGpuSolverPath();
    // Saved off while the node is still running: the next start is the change.
    if (m_consensus_running && !savedConsensusEnabled()) {
        showRestartWarning(true);
    }
}

void OptionsDialog::showEvent(QShowEvent* event)
{
    QDialog::showEvent(event);
    // The proxy may have come or gone since the dialog was built: Tor can die after start.
    m_tor_setup_advice->applyTorSetupAdvice(TorSetupAdvice::OnionProxyConfigured());
    fitToContents(/*grow_only=*/false);
}

void OptionsDialog::fitToContents(bool grow_only)
{
    // setMinimumSize resized this dialog to 700x540 before the rows existed,
    // and that counts as a user resize, so showing it does not grow it. Size
    // from the tallest tab's contents, not from Main by name. Hardware owns
    // the scroll area: it holds the graphics rows, and a shorter screen
    // scrolls those instead of crushing them. That is what keeps a 1366x768
    // laptop honest.
    QWidget* page = ui->tabWidget->currentWidget();
    if (!page || page->width() <= 0) return;
    layout()->activate();

    QSize content(0, 0);
    for (int i = 0; i < ui->tabWidget->count(); ++i) {
        QWidget* tab = ui->tabWidget->widget(i);
        tab->ensurePolished();
        QSize hint;
        // A scroll area's own hint is capped at a few dozen lines, so a tab that
        // scrolls (Hardware, Network) is sized from what it holds.
        if (QScrollArea* scroll = TabScrollArea(tab)) {
            QWidget* contents = scroll->widget();
            contents->ensurePolished();
            if (QLayout* contents_layout = contents->layout()) contents_layout->activate();
            hint = contents->sizeHint().expandedTo(contents->minimumSizeHint());
            if (QLayout* tab_layout = tab->layout()) {
                const QMargins margins = tab_layout->contentsMargins();
                hint += QSize(margins.left() + margins.right(), margins.top() + margins.bottom());
            }
        } else {
            hint = tab->sizeHint().expandedTo(tab->minimumSizeHint());
        }
        content = content.expandedTo(hint);
    }
    const int chrome_w = width() - page->width();
    const int chrome_h = height() - page->height();
    int want_w = qMax(minimumWidth(), content.width() + qMax(0, chrome_w));
    int want_h = qMax(minimumHeight(), content.height() + qMax(0, chrome_h));
    QScreen* screen = this->screen() ? this->screen() : QGuiApplication::primaryScreen();
    const QRect avail = screen ? screen->availableGeometry() : QRect();
    // availableGeometry is the screen area the window frame may occupy.
    // resize() sets the client size, so leave a margin for the title bar.
    if (avail.width() > 0) want_w = qMin(want_w, qMax(minimumWidth(), avail.width() - 32));
    if (avail.height() > 0) want_h = qMin(want_h, qMax(minimumHeight(), avail.height() - 48));
    // A normal open shows Main, so Hardware's viewport width is still 0 and
    // the vertical bar is not in the contents hint. Reserve it when the rows
    // are taller than the capped window.
    if (content.height() + qMax(0, chrome_h) > want_h) {
        want_w += ui->tabMainScrollArea->verticalScrollBar()->sizeHint().width();
        if (avail.width() > 0) want_w = qMin(want_w, qMax(minimumWidth(), avail.width() - 32));
    }
    if (grow_only) {
        want_w = qMax(want_w, width());
        want_h = qMax(want_h, height());
    }
    resize(want_w, want_h);
    // When a scrolling tab is already current, its viewport is real. The
    // vertical bar can appear or go as the height changes, which changes the
    // width the rows actually get. One more pass covers that difference.
    layout()->activate();
    QScrollArea* current_scroll = TabScrollArea(page);
    if (current_scroll && current_scroll->viewport()->width() > 0) {
        const int overflow = current_scroll->widget()->width() - current_scroll->viewport()->width();
        if (overflow > 0) {
            const int limit = avail.width() > 0 ? qMax(minimumWidth(), avail.width() - 32) : want_w + overflow;
            resize(qMin(width() + overflow, limit), height());
        }
    }
    // Growing keeps the top-left corner, so a dialog that grows after it has shown
    // (the card listing arrives later) can run its button row under the taskbar.
    // Pull the frame back inside the available area (F-722 re-walk, 12-13).
    if (isVisible() && avail.isValid()) {
        const QRect frame = frameGeometry();
        int dx = 0;
        int dy = 0;
        if (frame.right() > avail.right()) dx = avail.right() - frame.right();
        if (frame.bottom() > avail.bottom()) dy = avail.bottom() - frame.bottom();
        if (frame.left() + dx < avail.left()) dx = avail.left() - frame.left();
        if (frame.top() + dy < avail.top()) dy = avail.top() - frame.top();
        if (dx != 0 || dy != 0) move(pos() + QPoint(dx, dy));
    }
}

void OptionsDialog::setCurrentTab(OptionsDialog::Tab tab)
{
    QWidget *tab_widget = nullptr;
    if (tab == OptionsDialog::Tab::TAB_NETWORK) tab_widget = ui->tabNetwork;
    if (tab == OptionsDialog::Tab::TAB_MAIN) tab_widget = ui->tabMain;
    if (tab == OptionsDialog::Tab::TAB_HARDWARE) tab_widget = ui->tabHardware;
    if (tab_widget && ui->tabWidget->currentWidget() != tab_widget) {
        ui->tabWidget->setCurrentWidget(tab_widget);
    }
}

void OptionsDialog::setMapper()
{
    /* Main and Hardware. Position is not the settings key. */
    mapper->addMapping(ui->quicksilverAtStartup, OptionsModel::StartAtStartup);
    mapper->addMapping(ui->threadsScriptVerif, OptionsModel::ThreadsScriptVerif);
    mapper->addMapping(ui->databaseCache, OptionsModel::DatabaseCache);
    if (!m_gpu_solver_command_line) mapper->addMapping(ui->gpuSolverPath, OptionsModel::GpuSolverPath);
    mapper->addMapping(ui->allowCpuBlockMining, OptionsModel::AllowCpuBlockMining);
    mapper->addMapping(ui->prune, OptionsModel::Prune);
    mapper->addMapping(ui->pruneSize, OptionsModel::PruneSize);

    /* Vault */
    mapper->addMapping(ui->spendZeroConfChange, OptionsModel::SpendZeroConfChange);
    mapper->addMapping(ui->m_enable_psqt_controls, OptionsModel::EnablePSQTControls);

    /* Network */
    mapper->addMapping(ui->mapPortNatpmp, OptionsModel::MapPortNatpmp);
    mapper->addMapping(ui->allowIncoming, OptionsModel::Listen);
    mapper->addMapping(ui->enableServer, OptionsModel::Server);

    mapper->addMapping(ui->connectSocks, OptionsModel::ProxyUse);
    mapper->addMapping(ui->proxyIp, OptionsModel::ProxyIP);
    mapper->addMapping(ui->proxyPort, OptionsModel::ProxyPort);

    mapper->addMapping(ui->connectSocksTor, OptionsModel::ProxyUseTor);
    mapper->addMapping(ui->proxyIpTor, OptionsModel::ProxyIPTor);
    mapper->addMapping(ui->proxyPortTor, OptionsModel::ProxyPortTor);

    /* Window */
    if (QSystemTrayIcon::isSystemTrayAvailable()) {
        mapper->addMapping(ui->showTrayIcon, OptionsModel::ShowTrayIcon);
        mapper->addMapping(ui->minimizeToTray, OptionsModel::MinimizeToTray);
    }
    mapper->addMapping(ui->minimizeOnClose, OptionsModel::MinimizeOnClose);

    /* Display */
    if (!ui->lang->isHidden()) {
        mapper->addMapping(ui->lang, OptionsModel::Language);
    }
    mapper->addMapping(ui->unit, OptionsModel::DisplayUnit);
    mapper->addMapping(ui->thirdPartyTxUrls, OptionsModel::ThirdPartyTxUrls);
}

void OptionsDialog::configureLanguageRow(const QStringList& shipped_languages, QComboBox* languages, QLabel* language_label)
{
    const bool has_catalogues{!shipped_languages.isEmpty()};
    languages->setVisible(has_catalogues);
    language_label->setVisible(has_catalogues);
    languages->clear();
    if (!has_catalogues) return;

    languages->addItem(QStringLiteral("(") + tr("default") + QStringLiteral(")"), QVariant{QString{}});
    languages->addItem(tr("English (en)"), QStringLiteral("en"));
    for (const QString& code : shipped_languages) {
        const QString native_name{QLocale{code}.nativeLanguageName()};
        languages->addItem(QStringLiteral("%1 (%2)").arg(native_name, code), code);
    }
}

void OptionsDialog::setOkButtonState(bool fState)
{
    ui->okButton->setEnabled(fState);
}

void OptionsDialog::updateOkButtonState()
{
    m_gpu_choice_valid = !ui->gpuModeChoose->isChecked() || !hasListedGpuCards() || !m_gpu_device_list->tickedIds().isEmpty();
    m_gpu_choice_hint->setVisible(!m_gpu_choice_valid);
    setOkButtonState(m_proxy_valid && m_gpu_solver_valid && m_gpu_choice_valid);
}

void OptionsDialog::chooseGpuSolverPath()
{
    QPointer<OptionsDialog> self{this};
    GUIUtil::getOpenFileName(
        this,
        tr("Choose graphics helper"),
        ui->gpuSolverPath->text().trimmed(),
        tr("Executables (*)"),
        [self](const QString& selected) {
            if (self && !selected.isEmpty()) self->ui->gpuSolverPath->setText(selected);
        });
}

void OptionsDialog::stopGpuSolverProbe()
{
    if (!m_gpu_solver_probe) return;
    QProcess* probe = m_gpu_solver_probe;
    m_gpu_solver_probe = nullptr;
    // Cut the probe's signals to this dialog first. Called from the destructor, the
    // probe outlives OptionsDialog's members: ~QProcess, run later by ~QWidget's
    // deleteChildren(), emits errorOccurred for the killed process, and the handler
    // would read members of an object that is already only a QWidget (found by UBSan).
    QObject::disconnect(probe, nullptr, this, nullptr);
    probe->kill();
    probe->deleteLater();
}

void OptionsDialog::validateGpuSolverPath()
{
    stopGpuSolverProbe();
    const QString path = ui->gpuSolverPath->text().trimmed();
    ui->gpuSolverStatusLabel->setStyleSheet(QString());

    if (m_gpu_solver_command_line) {
        m_gpu_solver_valid = true;
        ui->gpuSolverStatusLabel->setText(tr("Using the graphics helper set on the command line: %1").arg(path));
        updateOkButtonState();
        return;
    }

    if (path.isEmpty()) {
        m_gpu_solver_valid = true;
        if (m_gpu_discovery && m_gpu_discovery->listing.outcome == cuckatoo::ListOutcome::kNoHelper) {
#ifdef Q_OS_WIN
            constexpr bool windows{true};
#else
            constexpr bool windows{false};
#endif
            auto missing = *m_gpu_discovery;
            missing.situation = cuckatoo::GpuSituation::kHelperMissing;
            const auto notice = gpusituation::StartupNoticeFor(missing, windows, {});
            ui->gpuSolverStatusLabel->setText(notice->headline + QStringLiteral("<br>") + notice->informative);
        } else {
            ui->gpuSolverStatusLabel->setText(tr("Using Quicksilver's graphics helper."));
        }
        updateOkButtonState();
        return;
    }

    const QFileInfo info(path);
    if (!info.exists() || !info.isFile() || !info.isExecutable()) {
        m_gpu_solver_valid = false;
        ui->gpuSolverStatusLabel->setStyleSheet(QStringLiteral("QLabel { color: red; }"));
        ui->gpuSolverStatusLabel->setText(
            !info.exists()
                ? tr("The selected graphics helper does not exist.")
                : tr("The selected graphics helper is not an executable file."));
        updateOkButtonState();
        return;
    }

    m_gpu_solver_valid = false;
    ui->gpuSolverStatusLabel->setText(tr("Checking the selected graphics helper…"));
    updateOkButtonState();

    QProcess* probe = new QProcess(this);
    m_gpu_solver_probe = probe;
    probe->setProgram(path);
    probe->setArguments({QStringLiteral("--list-devices")});
    probe->setProcessChannelMode(QProcess::ForwardedErrorChannel);

    connect(probe, QOverload<int, QProcess::ExitStatus>::of(&QProcess::finished), this,
            [this, probe](int exit_code, QProcess::ExitStatus exit_status) {
        if (m_gpu_solver_probe != probe) {
            probe->deleteLater();
            return;
        }
        m_gpu_solver_probe = nullptr;
        const bool available = exit_status == QProcess::NormalExit && exit_code == 0;
        m_gpu_solver_valid = available;
        if (available) {
            ui->gpuSolverStatusLabel->setText(tr("The selected graphics helper loaded successfully."));
        } else {
            ui->gpuSolverStatusLabel->setStyleSheet(QStringLiteral("QLabel { color: red; }"));
            ui->gpuSolverStatusLabel->setText(tr("The selected graphics helper was unable to load."));
        }
        updateOkButtonState();
        probe->deleteLater();
    });
    connect(probe, &QProcess::errorOccurred, this, [this, probe](QProcess::ProcessError error) {
        if (m_gpu_solver_probe != probe || error != QProcess::FailedToStart) return;
        m_gpu_solver_probe = nullptr;
        m_gpu_solver_valid = false;
        ui->gpuSolverStatusLabel->setStyleSheet(QStringLiteral("QLabel { color: red; }"));
        ui->gpuSolverStatusLabel->setText(tr("The selected graphics helper was unable to load."));
        updateOkButtonState();
        probe->deleteLater();
    });
    probe->start();
    QTimer::singleShot(cuckatoo::kListingLimit, this, [this, probe] {
        if (m_gpu_solver_probe != probe || probe->state() == QProcess::NotRunning) return;
        probe->kill();
    });
}

bool OptionsDialog::hasListedGpuCards() const
{
    return m_gpu_discovery && m_gpu_discovery->listing.outcome == cuckatoo::ListOutcome::kListed &&
           !m_gpu_discovery->listing.devices.empty();
}

void OptionsDialog::populateGpuDevices()
{
    if (!m_gpu_discovery) return;
    const bool cards_listed{hasListedGpuCards()};
    ui->gpuCardsHelp->setVisible(cards_listed);
    if (cards_listed) {
        const QStringList chosen{model ? model->getOption(OptionsModel::GpuDevices).toStringList() : QStringList{}};
        m_gpu_device_list->setDevices(*m_gpu_discovery, chosen, model ? model->getGpuDeviceNames() : QMap<QString, QString>{});
    } else if (m_gpu_discovery->listing.outcome == cuckatoo::ListOutcome::kNoHelper) {
#ifdef Q_OS_WIN
        constexpr bool windows{true};
#else
        constexpr bool windows{false};
#endif
        auto missing = *m_gpu_discovery;
        missing.situation = cuckatoo::GpuSituation::kHelperMissing;
        const auto notice = gpusituation::StartupNoticeFor(missing, windows, {});
        m_gpu_device_list->setListingState(notice->headline + QStringLiteral("<br>") + notice->informative);
    } else if (m_gpu_discovery->listing.outcome == cuckatoo::ListOutcome::kListed) {
        m_gpu_device_list->setListingState(tr("No graphics cards were found."));
    } else {
        m_gpu_device_list->setListingState(tr("Quicksilver couldn't list this computer's graphics cards. See the debug log."));
    }
    updateGpuMode();
}

void OptionsDialog::updateGpuMode()
{
    if (!m_gpu_device_list) return;
    const auto mode = ui->gpuModeCpu->isChecked() ? GpuDeviceList::Mode::kCpuOnly
                    : ui->gpuModeChoose->isChecked() ? GpuDeviceList::Mode::kChoose
                                                     : GpuDeviceList::Mode::kAutomatic;
    m_gpu_device_list->setMode(mode);
    updateOkButtonState();
}

void OptionsDialog::on_resetButton_clicked()
{
    if (model) {
        // confirmation dialog
        /*: Text explaining that the settings changed will not come into effect
            until the client is restarted. */
        QString reset_dialog_text = tr("Client restart required to activate changes.") + "<br><br>";
        /*: Text explaining to the user that the client's current settings
            will be backed up at a specific location. %1 is a stand-in
            argument for the backup location's path. */
        const QString data_dir = m_client_model ? m_client_model->dataDir()
                                                : GUIUtil::PathToQString(gArgs.GetDataDirNet());
        reset_dialog_text.append(tr("Current settings will be backed up at \"%1\".").arg(data_dir) + "<br><br>");
        /*: Text asking the user to confirm if they would like to proceed
            with a client shutdown. */
        reset_dialog_text.append(tr("Client will be shut down. Do you want to proceed?"));
        auto* box = new QMessageBox(this);
        box->setObjectName(QStringLiteral("optionsResetConfirm"));
        box->setIcon(QMessageBox::Question);
        //: Window title text of pop-up window shown when the user has chosen to reset options.
        box->setWindowTitle(tr("Confirm options reset"));
        box->setText(reset_dialog_text);
        box->setStandardButtons(QMessageBox::Yes | QMessageBox::Cancel);
        box->setDefaultButton(QMessageBox::Cancel);
        QPointer<OptionsDialog> self{this};
        GUIUtil::ShowModalMessageBoxAsynchronously(box, [self](int result, QAbstractButton*) {
            if (!self || result != QMessageBox::Yes) return;
            self->model->Reset();
            self->close();
            Q_EMIT self->quitOnReset();
        });
    }
}

void OptionsDialog::on_openQuicksilverConfButton_clicked()
{
    auto* config_msgbox = new QMessageBox(this);
    config_msgbox->setIcon(QMessageBox::Information);
    //: Window title text of pop-up box that allows opening up of configuration file.
    config_msgbox->setWindowTitle(tr("Configuration options"));
    /*: Explanatory text about the priority order of instructions considered by client.
        The order from high to low being: command-line, configuration file, GUI settings. */
    config_msgbox->setText(tr("The configuration file is used to specify advanced user options which override GUI settings. "
                             "Additionally, any command-line options will override this configuration file."));

    QPushButton* open_button = config_msgbox->addButton(tr("Continue"), QMessageBox::ActionRole);
    config_msgbox->addButton(tr("Cancel"), QMessageBox::RejectRole);
    open_button->setDefault(true);

    connect(config_msgbox, &QMessageBox::finished, this, [this, config_msgbox, open_button] {
        if (config_msgbox->clickedButton() != open_button) return;
        if (GUIUtil::openQuicksilverConf()) return;
        auto* err = new QMessageBox(QMessageBox::Critical, tr("Error"), tr("The configuration file could not be opened."), QMessageBox::Ok, this);
        GUIUtil::ShowModalDialogAsynchronously(err);
    });
    GUIUtil::ShowModalDialogAsynchronously(config_msgbox);
}

void OptionsDialog::on_okButton_clicked()
{
    if (!m_gpu_choice_valid) return;
    mapper->submit();
    if (model && (!ui->gpuModeChoose->isChecked() || hasListedGpuCards())) {
        const QStringList devices = ui->gpuModeAutomatic->isChecked() ? QStringList{}
                                  : ui->gpuModeCpu->isChecked() ? QStringList{QStringLiteral("cpu")}
                                                               : m_gpu_device_list->tickedIds();
        model->setOption(OptionsModel::GpuDevices, devices);
        model->setGpuDeviceNames(m_gpu_device_list->tickedNames());
    }
    applyConsensusChoice();
    accept();
    if (m_consensus_opt_in) {
        Q_EMIT consensusOptInRequested();
    }
    updateDefaultProxyNets();
}

void OptionsDialog::on_cancelButton_clicked()
{
    reject();
}

void OptionsDialog::on_showTrayIcon_stateChanged(int state)
{
    if (state == Qt::Checked) {
        ui->minimizeToTray->setEnabled(true);
    } else {
        ui->minimizeToTray->setChecked(false);
        ui->minimizeToTray->setEnabled(false);
    }
}

void OptionsDialog::togglePruneWarning(bool enabled)
{
    ui->pruneWarning->setVisible(!ui->pruneWarning->isVisible());
}

void OptionsDialog::showRestartWarning(bool fPersistent)
{
    ui->statusLabel->setStyleSheet("QLabel { color: red; }");

    if(fPersistent)
    {
        ui->statusLabel->setText(tr("Client restart required to activate changes."));
    }
    else
    {
        ui->statusLabel->setText(tr("This change would require a client restart."));
        // clear non-persistent status label after 10 seconds
        // Todo: should perhaps be a class attribute, if we extend the use of statusLabel
        QTimer::singleShot(10s, this, &OptionsDialog::clearStatusLabel);
    }
}

void OptionsDialog::clearStatusLabel()
{
    ui->statusLabel->clear();
    if (model && model->isRestartRequired()) {
        showRestartWarning(true);
    } else if (m_consensus_running && !savedConsensusEnabled()) {
        showRestartWarning(true);
    }
}

void OptionsDialog::updateProxyValidationState()
{
    // A proxy that is switched off is not checked. One that is on needs a host the
    // validator accepts now, not the field's cached mark, which typing resets and an
    // empty field never clears (S0230-B-02, S0239-B-01, S0239-B-03), and a port.
    const auto proxy_ok = [](QValidatedLineEdit* host, QLineEdit* port) {
        if (!host->isEnabled()) return true;
        QString text{host->text()};
        int pos{0};
        return !text.isEmpty() && ProxyAddressValidator{nullptr}.validate(text, pos) == QValidator::Acceptable &&
               port->text().toInt() > 0;
    };
    if (proxy_ok(ui->proxyIp, ui->proxyPort) && proxy_ok(ui->proxyIpTor, ui->proxyPortTor))
    {
        m_proxy_valid = true;
        updateOkButtonState();
        clearStatusLabel();
    }
    else
    {
        m_proxy_valid = false;
        updateOkButtonState();
        ui->statusLabel->setStyleSheet("QLabel { color: red; }");
        ui->statusLabel->setText(tr("The supplied proxy address is invalid."));
    }
}

void OptionsDialog::updateDefaultProxyNets()
{
    std::string proxyIpText{ui->proxyIp->text().toStdString()};
    if (!IsUnixSocketPath(proxyIpText)) {
        const std::optional<CNetAddr> ui_proxy_netaddr{LookupHost(proxyIpText, /*fAllowLookup=*/false)};
        const CService ui_proxy{ui_proxy_netaddr.value_or(CNetAddr{}), ui->proxyPort->text().toUShort()};
        proxyIpText = ui_proxy.ToStringAddrPort();
    }

    Proxy proxy;
    bool has_proxy;

    has_proxy = model->node().getProxy(NET_IPV4, proxy);
    ui->proxyReachIPv4->setChecked(has_proxy && proxy.ToString() == proxyIpText);

    has_proxy = model->node().getProxy(NET_IPV6, proxy);
    ui->proxyReachIPv6->setChecked(has_proxy && proxy.ToString() == proxyIpText);

    has_proxy = model->node().getProxy(NET_ONION, proxy);
    ui->proxyReachTor->setChecked(has_proxy && proxy.ToString() == proxyIpText);
}

ProxyAddressValidator::ProxyAddressValidator(QObject *parent) :
QValidator(parent)
{
}

namespace {
//! A host name the node can look up for -proxy: dot-separated labels of 1 to 63
//! letters, digits, underscores or hyphens, no label starting or ending with a
//! hyphen, 253 characters at most, one trailing dot (fully qualified) allowed.
//! The node hands names to getaddrinfo, so docker-style "tor_proxy" and
//! "tor.lan." work there. Nothing is resolved here; the node does that at startup.
bool IsHostNameSyntax(std::string name)
{
    if (!name.empty() && name.back() == '.') name.pop_back();
    if (name.empty() || name.size() > 253) return false;
    size_t label_start{0};
    while (label_start <= name.size()) {
        const size_t dot{name.find('.', label_start)};
        const size_t label_end{dot == std::string::npos ? name.size() : dot};
        const size_t length{label_end - label_start};
        if (length == 0 || length > 63) return false;
        if (name[label_start] == '-' || name[label_end - 1] == '-') return false;
        for (size_t i{label_start}; i < label_end; ++i) {
            const char c{name[i]};
            if (!(IsDigit(c) || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '-' || c == '_')) return false;
        }
        if (dot == std::string::npos) return true;
        label_start = dot + 1;
    }
    return false;
}
} // namespace

QValidator::State ProxyAddressValidator::validate(QString &input, int &pos) const
{
    Q_UNUSED(pos);
    uint16_t port{0};
    std::string hostname;
    if (!SplitHostPort(input.toStdString(), port, hostname) || port != 0) return QValidator::Invalid;

    CService serv(LookupNumeric(input.toStdString(), DEFAULT_GUI_PROXY_PORT));
    Proxy addrProxy = Proxy(serv, true);
    if (addrProxy.IsValid())
        return QValidator::Acceptable;

    // The node looks a -proxy host name up at startup (init.cpp, Lookup with name
    // lookup on by default), so a name such as localhost or a Tor host on the LAN
    // is a working setting, not an invalid one.
    if (IsHostNameSyntax(hostname)) return QValidator::Acceptable;

    return QValidator::Invalid;
}
