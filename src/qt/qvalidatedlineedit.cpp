// Copyright (c) 2011-2022 The Bitcoin Core developers
// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <qt/qvalidatedlineedit.h>

#include <qt/guiconstants.h>

#include <QEvent>
#include <QValidator>

QValidatedLineEdit::QValidatedLineEdit(QWidget* parent)
    : QLineEdit(parent)
{
    // Text set by any path, including a QDataWidgetMapper or a call through a
    // QLineEdit pointer, is checked; typing in the focused field is not, so it
    // never flashes red, and focus-out checks it (S0239-B-02).
    connect(this, &QValidatedLineEdit::textChanged, this, &QValidatedLineEdit::textChangedCheck);
}

void QValidatedLineEdit::textChangedCheck()
{
    if (hasFocus()) {
        markValid();
    } else {
        checkValidity();
    }
}

void QValidatedLineEdit::changeEvent(QEvent* event)
{
    // QWidget::setEnabled through a base pointer reaches here too (S0239-B-02).
    if (event->type() == QEvent::EnabledChange) {
        if (isEnabled()) {
            checkValidity();
        } else {
            setValid(true);
        }
    }
    QLineEdit::changeEvent(event);
}

void QValidatedLineEdit::setText(const QString& text)
{
    QLineEdit::setText(text);
    checkValidity();
}

void QValidatedLineEdit::setValid(bool _valid)
{
    if(_valid == this->valid)
    {
        return;
    }

    if(_valid)
    {
        setStyleSheet("");
    }
    else
    {
        setStyleSheet("QValidatedLineEdit { " STYLE_INVALID "}");
    }
    this->valid = _valid;
}

void QValidatedLineEdit::focusInEvent(QFocusEvent *evt)
{
    // Clear invalid flag on focus
    setValid(true);

    QLineEdit::focusInEvent(evt);
}

void QValidatedLineEdit::focusOutEvent(QFocusEvent *evt)
{
    checkValidity();

    QLineEdit::focusOutEvent(evt);
}

void QValidatedLineEdit::markValid()
{
    // As long as a user is typing ensure we display state as valid
    setValid(true);
}

void QValidatedLineEdit::clear()
{
    setValid(true);
    QLineEdit::clear();
}

void QValidatedLineEdit::setEnabled(bool enabled)
{
    if (!enabled)
    {
        // A disabled QValidatedLineEdit should be marked valid
        setValid(true);
    }
    else
    {
        // Recheck validity when QValidatedLineEdit gets enabled
        checkValidity();
    }

    QLineEdit::setEnabled(enabled);
}

void QValidatedLineEdit::checkValidity()
{
    if (text().isEmpty())
    {
        setValid(true);
    }
    else
    {
        setValid(textAccepted());
    }

    Q_EMIT validationDidChange(this);
}

void QValidatedLineEdit::setCheckValidator(const QValidator *v)
{
    checkValidator = v;
    checkValidity();
}

bool QValidatedLineEdit::textAccepted() const
{
    if (!hasAcceptableInput()) return false;
    if (!checkValidator) return true;
    QString input = text();
    int pos = 0;
    return checkValidator->validate(input, pos) == QValidator::Acceptable;
}

bool QValidatedLineEdit::isValid() const
{
    // An enabled field whose text the validators reject is never valid, whether
    // or not it has been checked since it last changed (S0239-B-03). A disabled
    // field is valid, as setEnabled(false) marks it: a proxy the user switched
    // off is not checked (d23630fe, OptionTests). Otherwise the mark stands: a
    // caller may mark a required empty field invalid.
    if (isEnabled() && !text().isEmpty() && !textAccepted()) return false;
    return valid;
}
