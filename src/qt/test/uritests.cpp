// Copyright (c) 2009-2018 The Bitcoin Core developers
// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <qt/test/uritests.h>

#include <qt/guiutil.h>
#include <qt/vaultmodel.h>

#include <QUrl>

void URITests::uriTests()
{
    SendCoinsRecipient rv;
    QUrl uri;
    const QString address = QStringLiteral("Sdi75iY4Nh5sWqimYrQgkDM9otbBeuqEQp");

    uri.setUrl(QString("quicksilver:%1?req-dontexist=").arg(address));
    QVERIFY(!GUIUtil::parseQuicksilverURI(uri, &rv));

    uri.setUrl(QString("quicksilver:%1?dontexist=").arg(address));
    QVERIFY(GUIUtil::parseQuicksilverURI(uri, &rv));
    QVERIFY(rv.address == address);
    QVERIFY(rv.label == QString());
    QVERIFY(rv.amount == 0);

    uri.setUrl(QString("quicksilver:%1?label=Quicksilver Example Address").arg(address));
    QVERIFY(GUIUtil::parseQuicksilverURI(uri, &rv));
    QVERIFY(rv.address == address);
    QVERIFY(rv.label == QString("Quicksilver Example Address"));
    QVERIFY(rv.amount == 0);

    uri.setUrl(QString("quicksilver:%1?amount=0.001").arg(address));
    QVERIFY(GUIUtil::parseQuicksilverURI(uri, &rv));
    QVERIFY(rv.address == address);
    QVERIFY(rv.label == QString());
    QVERIFY(rv.amount == 100000);

    uri.setUrl(QString("quicksilver:%1?amount=1.001").arg(address));
    QVERIFY(GUIUtil::parseQuicksilverURI(uri, &rv));
    QVERIFY(rv.address == address);
    QVERIFY(rv.label == QString());
    QVERIFY(rv.amount == 100100000);

    uri.setUrl(QString("quicksilver:%1?amount=100&label=Quicksilver Example").arg(address));
    QVERIFY(GUIUtil::parseQuicksilverURI(uri, &rv));
    QVERIFY(rv.address == address);
    QVERIFY(rv.amount == 10000000000LL);
    QVERIFY(rv.label == QString("Quicksilver Example"));

    uri.setUrl(QString("quicksilver:%1?message=Quicksilver Example Address").arg(address));
    QVERIFY(GUIUtil::parseQuicksilverURI(uri, &rv));
    QVERIFY(rv.address == address);
    QVERIFY(rv.label == QString());

    QVERIFY(GUIUtil::parseQuicksilverURI(QString("quicksilver:%1?message=Quicksilver Example Address").arg(address), &rv));
    QVERIFY(rv.address == address);
    QVERIFY(rv.label == QString());

    uri.setUrl(QString("quicksilver:%1?req-message=Quicksilver Example Address").arg(address));
    QVERIFY(GUIUtil::parseQuicksilverURI(uri, &rv));

    // Commas in amounts are not allowed.
    uri.setUrl(QString("quicksilver:%1?amount=1,000&label=Quicksilver Example").arg(address));
    QVERIFY(!GUIUtil::parseQuicksilverURI(uri, &rv));

    uri.setUrl(QString("quicksilver:%1?amount=1,000.0&label=Quicksilver Example").arg(address));
    QVERIFY(!GUIUtil::parseQuicksilverURI(uri, &rv));

    uri.setUrl(QString("quicksilver:%1?amount=1.000,5&label=Quicksilver Example").arg(address));
    QVERIFY(!GUIUtil::parseQuicksilverURI(uri, &rv));

    // There are two amount specifications. The last value wins.
    uri.setUrl(QString("quicksilver:%1?amount=100&amount=200&label=Quicksilver Example").arg(address));
    QVERIFY(GUIUtil::parseQuicksilverURI(uri, &rv));
    QVERIFY(rv.address == address);
    QVERIFY(rv.amount == 20000000000LL);
    QVERIFY(rv.label == QString("Quicksilver Example"));

    // The first amount value is correct. However, the second amount value is not valid. Hence, the URI is not valid.
    uri.setUrl(QString("quicksilver:%1?amount=100&amount=1,000&label=Quicksilver Example").arg(address));
    QVERIFY(!GUIUtil::parseQuicksilverURI(uri, &rv));

    // Test label containing a question mark ('?').
    uri.setUrl(QString("quicksilver:%1?amount=100&label=?").arg(address));
    QVERIFY(GUIUtil::parseQuicksilverURI(uri, &rv));
    QVERIFY(rv.address == address);
    QVERIFY(rv.amount == 10000000000LL);
    QVERIFY(rv.label == QString("?"));

    // An escape sequence decodes: formatQuicksilverURI writes a '?' in a label
    // as %3F, so reading it back as the literal "%3F" broke our own round trip
    // (S0297-B-01, S0297-B-02).
    uri.setUrl(QString("quicksilver:%1?amount=100&label=%3F").arg(address));
    QVERIFY(GUIUtil::parseQuicksilverURI(uri, &rv));
    QVERIFY(rv.address == address);
    QVERIFY(rv.amount == 10000000000LL);
    QCOMPARE(rv.label, QString("?"));

    // The message is read as well as the label.
    uri.setUrl(QString("quicksilver:%1?message=Quicksilver Example Address").arg(address));
    QVERIFY(GUIUtil::parseQuicksilverURI(uri, &rv));
    QCOMPARE(rv.message, QString("Quicksilver Example Address"));

    // What formatQuicksilverURI writes, parseQuicksilverURI reads back unchanged,
    // including the characters a query gives meaning to.
    SendCoinsRecipient sent;
    sent.address = address;
    sent.amount = 123456789;
    sent.label = QString("a&b#c%d=e?f+g h");
    sent.message = QString("m&n#o%p=q?r+s t");
    SendCoinsRecipient received;
    QVERIFY(GUIUtil::parseQuicksilverURI(GUIUtil::formatQuicksilverURI(sent), &received));
    QCOMPARE(received.address, sent.address);
    QCOMPARE(received.amount, sent.amount);
    QCOMPARE(received.label, sent.label);
    QCOMPARE(received.message, sent.message);
}

void URITests::uriLabelAndMessageDropControlAndBidi()
{
    // A decoded label or message could carry newlines, NUL and bidi overrides
    // into the send form and the address book, where U+202E makes a label read
    // backwards. They are dropped; the rest of the text is kept.
    const QString address = QStringLiteral("Sdi75iY4Nh5sWqimYrQgkDM9otbBeuqEQp");
    SendCoinsRecipient rv;
    QVERIFY(GUIUtil::parseQuicksilverURI(
        // Concatenated, not arg(): QString::arg would read "%00" as a placeholder.
        QStringLiteral("quicksilver:") + address + QStringLiteral("?label=pay%0Ame%0D%00now&message=line%0Aone%E2%80%AEtxt.exe&amount=1"), &rv));
    QCOMPARE(rv.address, address);
    QCOMPARE(rv.amount, CAmount{100000000});
    QCOMPARE(rv.label, QString("paymenow"));
    QCOMPARE(rv.message, QString("lineonetxt.exe"));

    // Every C0 control, and each bidi embedding, override and isolate character.
    QString dirty = QStringLiteral("a");
    for (char16_t u = 0x01; u < 0x20; ++u) dirty.append(QChar(u));
    for (char16_t u : {0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2066, 0x2067, 0x2068, 0x2069}) dirty.append(QChar(u));
    // Ruling 2 A: DEL, every C1 control, U+2028/U+2029 and LRM, RLM, ALM.
    dirty.append(QChar(0x007F));
    for (char16_t u = 0x80; u <= 0x9F; ++u) dirty.append(QChar(u));
    for (char16_t u : {0x2028, 0x2029, 0x200E, 0x200F, 0x061C}) dirty.append(QChar(u));
    dirty.append(QStringLiteral("b"));
    // Characters next to those ranges are text and stay.
    dirty.append(QChar(0x202F)).append(QChar(0x2065)).append(QChar(0x206A)).append(QChar(0x00E9));
    dirty.append(QChar(0x007E)).append(QChar(0x00A0)).append(QChar(0x2027)).append(QChar(0x200D)).append(QChar(0x2010));
    dirty.append(QChar(0x061B)).append(QChar(0x061D));
    SendCoinsRecipient sent;
    sent.address = address;
    sent.label = dirty;
    sent.message = dirty;
    SendCoinsRecipient received;
    QVERIFY(GUIUtil::parseQuicksilverURI(GUIUtil::formatQuicksilverURI(sent), &received));
    const QString clean = QStringLiteral("ab") + QChar(0x202F) + QChar(0x2065) + QChar(0x206A) + QChar(0x00E9) +
                          QChar(0x007E) + QChar(0x00A0) + QChar(0x2027) + QChar(0x200D) + QChar(0x2010) +
                          QChar(0x061B) + QChar(0x061D);
    QCOMPARE(received.label, clean);
    QCOMPARE(received.message, clean);

    // Each new range on its own, through the decoder: DEL, C1 (U+0085 NEL),
    // U+2028, U+2029, LRM, RLM and ALM.
    QVERIFY(GUIUtil::parseQuicksilverURI(
        QStringLiteral("quicksilver:") + address +
            QStringLiteral("?label=a%7Fb%C2%85c%E2%80%A8d%E2%80%A9e&message=f%E2%80%8Eg%E2%80%8Fh%D8%9Ci"), &received));
    QCOMPARE(received.label, QString("abcde"));
    QCOMPARE(received.message, QString("fghi"));
}
