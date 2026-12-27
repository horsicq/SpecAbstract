/* Copyright (c) 2019-2026 hors<horsicq@gmail.com>
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in all
 * copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 */
#include "nfd_text.h"

#include <QRegularExpression>

// Text header regex-based detections (migrated from SpecAbstract/signatures.cpp)
static NFD_Binary::STRING_RECORD g_TEXT_Exp_records[] = {
    {{0, XBinary::FT_TEXT, XScanEngine::RECORD_TYPE_SOURCECODE, XScanEngine::RECORD_NAME_CCPP, "", ""}, "#include [\"<].*?[>\"]"},
    {{0, XBinary::FT_TEXT, XScanEngine::RECORD_TYPE_SOURCECODE, XScanEngine::RECORD_NAME_CCPP, "", "header"}, "#ifndef (\\w+).*\\s+#define \\1"},
    {{0, XBinary::FT_TEXT, XScanEngine::RECORD_TYPE_SOURCECODE, XScanEngine::RECORD_NAME_HTML, "", ""}, "^<(!DOCTYPE )?[Hh][Tt][Mm][Ll]"},
    {{0, XBinary::FT_TEXT, XScanEngine::RECORD_TYPE_SOURCECODE, XScanEngine::RECORD_NAME_PHP, "", ""}, "^<\\?php"},
    {{0, XBinary::FT_TEXT, XScanEngine::RECORD_TYPE_SOURCECODE, XScanEngine::RECORD_NAME_PYTHON, "", ""}, "import"},
    {{0, XBinary::FT_TEXT, XScanEngine::RECORD_TYPE_SOURCECODE, XScanEngine::RECORD_NAME_XML, "", ""}, "^<\\?xml"},
    {{0, XBinary::FT_TEXT, XScanEngine::RECORD_TYPE_SOURCECODE, XScanEngine::RECORD_NAME_SHELL, "", ""}, "#!"},
};

NFD_Binary::STRING_RECORD *NFD_TEXT::getTextExpRecords()
{
    return g_TEXT_Exp_records;
}

qint32 NFD_TEXT::getTextExpRecordsSize()
{
    return sizeof(g_TEXT_Exp_records);
}

namespace {

void addTextRecord(NFD_Binary::BINARYINFO_STRUCT *pBinaryInfo, XScanEngine::RECORD_NAME key, const QString &sType, const QString &sName, const QString &sVersion,
                   const QString &sInfo)
{
    NFD_Binary::SCANS_STRUCT scansStruct = NFD_Binary::getScansStruct(0, XBinary::FT_BINARY, XScanEngine::RECORD_TYPE_SOURCECODE, key, sVersion, sInfo, 0);
    scansStruct.sType = sType;
    scansStruct.sName = sName;
    pBinaryInfo->basic_info.mapResultTexts.insert(key, NFD_Binary::scansToScan(&(pBinaryInfo->basic_info), &scansStruct));
}

}  // namespace

void NFD_Binary::handle_Texts(QIODevice *pDevice, XScanEngine::SCAN_OPTIONS *pOptions, NFD_Binary::BINARYINFO_STRUCT *pBinaryInfo, XBinary::PDSTRUCT *pPdStruct)
{
    XBinary binary(pDevice, pOptions->bIsImage);

    const bool bIsText = pBinaryInfo->bIsPlainText || (pBinaryInfo->unicodeType != XBinary::UNICODE_TYPE_NONE) || pBinaryInfo->bIsUTF8;
    const QString &sText = pBinaryInfo->sHeaderText;

    if (bIsText) {
        // DiE keeps text files under the Binary root and reports their encoding
        // as a format record. NFD used to replace the root with Plain Text.
        SCANS_STRUCT ssFormat = NFD_Binary::getScansStruct(0, XBinary::FT_BINARY, XScanEngine::RECORD_TYPE_FORMAT, XScanEngine::RECORD_NAME_PLAIN, "", "", 0);
        ssFormat.sType = "format";
        ssFormat.sName = pBinaryInfo->bIsUTF8 ? QString("UTF-8 text") : QString("Plain text");

        QByteArray baHeader = binary.read_array(0, qMin(binary.getSize(), (qint64)4096));
        qint32 nLF = baHeader.indexOf('\n');

        if (nLF != -1) {
            bool bCRLF = ((nLF > 0) && (baHeader.at(nLF - 1) == '\r')) || (((nLF + 1) < baHeader.size()) && (baHeader.at(nLF + 1) == '\r'));
            ssFormat.sInfo = bCRLF ? QString("CRLF") : QString("LF");
        } else if (baHeader.indexOf('\r') != -1) {
            ssFormat.sInfo = "CR";
        }

        pBinaryInfo->basic_info.mapResultFormats.insert(ssFormat.name, NFD_Binary::scansToScan(&(pBinaryInfo->basic_info), &ssFormat));

        const QRegularExpression::PatternOptions multiline = QRegularExpression::MultilineOption;
        bool bHeader = QRegularExpression("^#ifndef\\s+(\\w+)[^\\r\\n]*\\s+^#define\\s+\\1\\b", multiline).match(sText).hasMatch() ||
                       QRegularExpression("#\\s*pragma\\s+(?:once|hdrstop)").match(sText).hasMatch();
        bool bCpp = QRegularExpression("^(?:class\\b|virtual\\b|public:|private:|template\\b)", multiline).match(sText).hasMatch() &&
                    !QRegularExpression("\\sdef\\s").match(sText).hasMatch();
        bool bCSource = bHeader || bCpp;
        QRegularExpression includeExpression("^#include\\s+[\"<].*?[>\"]", multiline);
        QRegularExpressionMatchIterator iterator = includeExpression.globalMatch(sText);

        while (iterator.hasNext()) {
            QString sInclude = iterator.next().captured(0);
            bCSource = true;

            if (!sInclude.contains('.')) {
                bCpp = true;
            }
        }

        if (!bCSource) {
            bCSource = QRegularExpression("^#define\\b", multiline).match(sText).hasMatch();
        }

        if (bCSource) {
            addTextRecord(pBinaryInfo, XScanEngine::RECORD_NAME_CCPP, "source", bCpp ? QString("C++") : QString("C/C++"), "", bHeader ? QString("header") : QString());
        }

        QRegularExpression htmlExpression("^<\\s*(?:!DOCTYPE\\s+)?html\\b[^>]*>", QRegularExpression::MultilineOption | QRegularExpression::CaseInsensitiveOption);
        if (htmlExpression.match(sText).hasMatch()) {
            addTextRecord(pBinaryInfo, XScanEngine::RECORD_NAME_HTML, "source", "HTML", "", "");
        }

        if (QRegularExpression("import\\s").match(sText).hasMatch() && QRegularExpression("class\\s").match(sText).hasMatch() && sText.contains("self") &&
            QRegularExpression("\\sdef\\s").match(sText).hasMatch()) {
            addTextRecord(pBinaryInfo, XScanEngine::RECORD_NAME_PYTHON, "source", "Python", "", "");
        }

        if (sText.startsWith("<?xml")) {
            QString sVersion;
            QRegularExpressionMatch versionMatch = QRegularExpression("version=\"(.*?)\"").match(sText);

            if (versionMatch.hasMatch()) {
                sVersion = versionMatch.captured(1);
            }

            addTextRecord(pBinaryInfo, XScanEngine::RECORD_NAME_XML, "source", "XML", sVersion, "");
        }

        if (sText.startsWith("<?php")) {
            addTextRecord(pBinaryInfo, XScanEngine::RECORD_NAME_PHP, "source", "PHP", "", "");
        }
    }

    // A script may carry a binary payload (for example Makeself), so shebang
    // recognition must not be restricted to files classified as plain text.
    QString sFirstLine = sText.section('\n', 0, 0).trimmed();
    QRegularExpressionMatch interpreterMatch = QRegularExpression("^#!\\s*(?:.*/)?(?:env\\s+)?([^\\s]+)").match(sFirstLine);

    if (interpreterMatch.hasMatch()) {
        QString sInterpreter = interpreterMatch.captured(1);

        if (sInterpreter.endsWith(".exe", Qt::CaseInsensitive)) {
            sInterpreter.chop(4);
        }

        QString sName;

        if (sInterpreter.compare("sh", Qt::CaseInsensitive) == 0) {
            sName = "Shell";
        } else if (!sInterpreter.isEmpty()) {
            sName = sInterpreter.toLower();
            sName[0] = sName.at(0).toUpper();
        }

        if (!sName.isEmpty()) {
            addTextRecord(pBinaryInfo, XScanEngine::RECORD_NAME_SHELL, "script", sName, "", "");
        }
    }

    Q_UNUSED(pPdStruct)
}
