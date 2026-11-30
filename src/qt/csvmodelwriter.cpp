// Copyright (c) 2011-2018 The Bitcoin Core developers
// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <qt/csvmodelwriter.h>

#include <QAbstractItemModel>
#include <QSaveFile>
#include <QRegularExpression>
#include <QTextStream>
#include <QtGlobal>

CSVModelWriter::CSVModelWriter(const QString& _filename, QObject* parent)
    : QObject(parent),
      filename(_filename)
{
}

void CSVModelWriter::setModel(const QAbstractItemModel *_model)
{
    this->model = _model;
}

void CSVModelWriter::addColumn(const QString &title, int column, int role)
{
    Column col;
    col.title = title;
    col.column = column;
    col.role = role;

    columns.append(col);
}

/** A text cell a spreadsheet would run as a formula gets a leading quote
 *  (S0214-C-05, S0220-B-01). Numbers, typed or as plain decimal text such as an exported
 *  amount "-1.50000000", stay numeric. */
QString CSVModelWriter::cellText(const QVariant& data)
{
    QString value = data.toString();
    switch (data.userType()) {
    case QMetaType::Int: case QMetaType::UInt: case QMetaType::LongLong:
    case QMetaType::ULongLong: case QMetaType::Double: case QMetaType::Bool:
        return value;
    default:
        break;
    }
    static const QRegularExpression plain_number{QStringLiteral("^[+-]?[0-9]+(\\.[0-9]+)?$")};
    if (!value.isEmpty() && QStringLiteral("=+-@\t\r").contains(value.front()) && !plain_number.match(value).hasMatch()) {
        value.prepend(QLatin1Char('\''));
    }
    return value;
}

static void writeValue(QTextStream &f, const QString &value)
{
    QString escaped = value;
    escaped.replace('"', "\"\"");
    f << "\"" << escaped << "\"";
}

static void writeSep(QTextStream &f)
{
    f << ",";
}

static void writeNewline(QTextStream &f)
{
    f << "\n";
}

bool CSVModelWriter::write()
{
    // Written to a temporary file and moved over the target only when complete,
    // so a failed export leaves an earlier file whole (S0220-B-04).
    QSaveFile file(filename);
    if(!file.open(QIODevice::WriteOnly | QIODevice::Text))
        return false;
    QTextStream out(&file);
    // Labels may hold any script: write UTF-8 whatever the locale (S0220-B-02).
#if QT_VERSION < QT_VERSION_CHECK(6, 0, 0)
    out.setCodec("UTF-8");
#else
    out.setEncoding(QStringConverter::Utf8);
#endif

    int numRows = 0;
    if(model)
    {
        numRows = model->rowCount();
    }

    // Header row
    for(int i=0; i<columns.size(); ++i)
    {
        if(i!=0)
        {
            writeSep(out);
        }
        writeValue(out, columns[i].title);
    }
    writeNewline(out);

    // Data rows
    for(int j=0; j<numRows; ++j)
    {
        for(int i=0; i<columns.size(); ++i)
        {
            if(i!=0)
            {
                writeSep(out);
            }
            writeValue(out, cellText(model->index(j, columns[i].column).data(columns[i].role)));
        }
        writeNewline(out);
    }

    // A full disk shows in the stream before the file is committed (S0220-B-04).
    out.flush();
    if (out.status() != QTextStream::Ok) {
        file.cancelWriting();
        file.commit();
        return false;
    }
    return file.commit();
}
