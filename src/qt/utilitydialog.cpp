// Copyright (c) 2011-2022 The Bitcoin Core developers
// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <quicksilver-build-config.h> // IWYU pragma: keep

#include <qt/utilitydialog.h>

#include <qt/benchpanel.h>
#include <qt/forms/ui_helpmessagedialog.h>

#include <qt/guiutil.h>

#include <clientversion.h>
#include <common/args.h>
#include <util/strencodings.h>

#include <iostream>

#include <QCloseEvent>
#include <QLabel>
#include <QMainWindow>
#include <QPushButton>
#include <QRegularExpression>
#include <QString>
#include <QTextCursor>
#include <QTextTable>
#include <QVBoxLayout>

QString LicenseTextToHtml(const QString& license)
{
    // Escape first, so the text reads as written whatever it holds, then make
    // each <https://...> a link (S0249-B-02). Only a web address in angle
    // brackets becomes one.
    QString html = license.toHtmlEscaped();
    static const QRegularExpression uri(QStringLiteral("&lt;(https?://[^\\s]+?)&gt;"));
    html.replace(uri, QStringLiteral("<a href=\"\\1\">\\1</a>"));
    html.replace(QStringLiteral("\n"), QStringLiteral("<br>"));
    return html;
}

/** "Help message" or "About" dialog box */
HelpMessageDialog::HelpMessageDialog(QWidget *parent, bool about) :
    QDialog(parent, GUIUtil::dialog_flags),
    ui(new Ui::HelpMessageDialog)
{
    ui->setupUi(this);

    QString version = QString{CLIENT_NAME} + " " + tr("version") + " " + QString::fromStdString(FormatFullVersion());

    if (about)
    {
        setWindowTitle(tr("About %1").arg(CLIENT_NAME));

        const std::string licenseInfo = LicenseInfo();
        const QString licenseInfoHTML = LicenseTextToHtml(QString::fromStdString(licenseInfo));

        ui->aboutMessage->setVerticalScrollBarPolicy(Qt::ScrollBarAsNeeded);
        text = version + "\n" + QString::fromStdString(FormatParagraph(licenseInfo));
        ui->aboutMessage->setHtml(version.toHtmlEscaped() + "<br><br>" + licenseInfoHTML);
        ui->aboutMessage->setWordWrapMode(QTextOption::WordWrap);
        ui->helpMessage->setVisible(false);
    } else {
        setWindowTitle(tr("Command-line options"));
        QString header = "The quicksilver application provides a graphical interface for interacting with " CLIENT_NAME ".\n\n"
                         "It combines the core functionalities of quicksilver-daemon with a user-friendly interface for vault management, transaction history, and network statistics.\n\n"
                         "It is suitable for users who prefer a graphical over a command-line interface.\n\n"
                         "You can optionally specify a payment [URI] in the quicksilver: form, e.g. quicksilver:<address>?amount=1.\n\n"
                         "Usage: quicksilver [options] [URI]\n\n";
        QTextCursor cursor(ui->helpMessage->document());
        cursor.insertText(version);
        cursor.insertBlock();
        cursor.insertText(header);
        cursor.insertBlock();

        std::string strUsage = gArgs.GetHelpMessage();
        QString coreOptions = QString::fromStdString(strUsage);
        text = version + "\n\n" + header + "\n" + coreOptions;

        QTextTableFormat tf;
        tf.setBorderStyle(QTextFrameFormat::BorderStyle_None);
        tf.setCellPadding(2);
        QVector<QTextLength> widths;
        widths << QTextLength(QTextLength::PercentageLength, 35);
        widths << QTextLength(QTextLength::PercentageLength, 65);
        tf.setColumnWidthConstraints(widths);

        QTextCharFormat bold;
        bold.setFontWeight(QFont::Bold);

        for (const QString &line : coreOptions.split("\n")) {
            if (line.startsWith("  -"))
            {
                cursor.currentTable()->appendRows(1);
                cursor.movePosition(QTextCursor::PreviousCell);
                cursor.movePosition(QTextCursor::NextRow);
                cursor.insertText(line.trimmed());
                cursor.movePosition(QTextCursor::NextCell);
            } else if (line.startsWith("   ")) {
                cursor.insertText(line.trimmed()+' ');
            } else if (line.size() > 0) {
                //Title of a group
                if (cursor.currentTable())
                    cursor.currentTable()->appendRows(1);
                cursor.movePosition(QTextCursor::Down);
                cursor.insertText(line.trimmed(), bold);
                cursor.insertTable(1, 2, tf);
            }
        }

        ui->helpMessage->moveCursor(QTextCursor::Start);
        ui->aboutMessage->setVisible(false);
        ui->aboutLogo->setVisible(false);
    }

    // The page grammar: the text in one panel titled like the window, the OK
    // button below it.
    BenchPanel::Adopt(this, ui->okButton, QStringLiteral("helpPanel"), windowTitle());
    for (QPushButton* button : findChildren<QPushButton*>()) {
        button->setProperty("class", QStringLiteral("benchQuiet"));
    }

    GUIUtil::handleCloseWindowShortcut(this);
}

HelpMessageDialog::~HelpMessageDialog()
{
    delete ui;
}

void HelpMessageDialog::printToConsole()
{
    // On other operating systems, the expected action is to print the message to the console.
    tfm::format(std::cout, "%s", qPrintable(text));
}

void HelpMessageDialog::showOrPrint()
{
#if defined(WIN32)
    // On Windows, show a message box, as there is no stderr/stdout in windowed applications
    exec();
#else
    // On other operating systems, print help text to console
    printToConsole();
#endif
}


/** "Shutdown" window */
ShutdownWindow::ShutdownWindow(QWidget *parent, Qt::WindowFlags f):
    QWidget(parent, f)
{
    QVBoxLayout *layout = new QVBoxLayout();
    layout->addWidget(new QLabel(
        tr("%1 is shutting down…").arg(CLIENT_NAME) + "<br /><br />" +
        tr("Do not shut down the computer until this window disappears.")));
    setLayout(layout);
    // No Ctrl+W: closeEvent() refuses every close, so the window goes only
    // when shutdown deletes it (S0249-B-08).
}

QWidget* ShutdownWindow::showShutdownWindow(QMainWindow* window)
{
    assert(window != nullptr);

    // Show a simple window indicating shutdown status
    auto* shutdownWindow = new ShutdownWindow();
    shutdownWindow->setWindowTitle(window->windowTitle());

    // Size it, centre it on where the main window was, then show it, so it
    // never appears in one place and jumps to another (c05b-10). move() places
    // the frame, so the frame's size is used; create() makes the platform
    // window first, so the frame margins are known before it is shown.
    shutdownWindow->adjustSize();
    shutdownWindow->create();
    const QPoint global = window->mapToGlobal(window->rect().center());
    const QSize frame = shutdownWindow->frameGeometry().size();
    shutdownWindow->move(global.x() - frame.width() / 2, global.y() - frame.height() / 2);
    shutdownWindow->show();
    return shutdownWindow;
}

void ShutdownWindow::closeEvent(QCloseEvent *event)
{
    event->ignore();
}
