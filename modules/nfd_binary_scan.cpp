/* Copyright (c) 2017-2026 hors<horsicq@gmail.com>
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
#include "nfd_binary.h"
#include "xscanengine.h"
#include "xbinary.h"
#include "xpe.h"
#include "xarchive.h"

#include <QHashFunctions>
#include <QRegularExpression>
#include <QVector>
#include <algorithm>

namespace {

struct ScanContext {
    QMap<XScanEngine::RECORD_NAME, NFD_Binary::SCANS_STRUCT> *pMapRecords;
    NFD_Binary::BASIC_INFO *pBasicInfo;
    XBinary::FT fileType1;
    XBinary::FT fileType2;
    DETECTTYPE detectType;
    const char *pszLabel;

    bool accepts(const NFD_Binary::_BASICINFO &info, bool bReplace = false) const
    {
        if ((info.fileType != fileType1) && (info.fileType != fileType2)) return false;

        return !pMapRecords->contains(info.name) || pBasicInfo->scanOptions.bShowInternalDetects || bReplace;
    }

    // Keep table strings as const char * until internal details are requested.
    template <typename Value>
    void recordMatch(const NFD_Binary::_BASICINFO &info, const Value &sValue, qint64 nOffset = 0, bool bReplace = false) const
    {
        if (bReplace || !pMapRecords->contains(info.name)) {
            const NFD_Binary::SCANS_STRUCT record =
                NFD_Binary::getScansStruct(info.nVariant, info.fileType, info.type, info.name, info.pszVersion, info.pszInfo, nOffset);
            pMapRecords->insert(record.name, record);
#ifdef QT_DEBUG
            if (pszLabel) {
                qDebug("%s SCAN: %s", pszLabel, NFD_Binary::SCANS_STRUCT_toString(&record).toLatin1().data());
            }
#endif
        }

        // Every matching table row contributes its own details, even when the map keeps an earlier match.
        if (pBasicInfo->scanOptions.bShowInternalDetects) {
            NFD_Binary::DETECT_RECORD heurRecord = {};
            heurRecord.nVariant = info.nVariant;
            heurRecord.fileType = info.fileType;
            heurRecord.type = info.type;
            heurRecord.name = info.name;
            heurRecord.sVersion = info.pszVersion;
            heurRecord.sInfo = info.pszInfo;
            heurRecord.nOffset = nOffset;
            heurRecord.filepart = pBasicInfo->id.filePart;
            heurRecord.detectType = detectType;
            heurRecord.sValue = sValue;
            pBasicInfo->listHeurs.append(heurRecord);
        }
    }
};

using StringHash = decltype(qHash(QString()));

// Hashes narrow the search. Check the full text and keep equal rows in table order.
class StringRecordIndex {
    struct Entry {
        StringHash hash;
        const NFD_Binary::STRING_RECORD *record;
    };

public:
    explicit StringRecordIndex(qint32 count)
    {
        m_entries.reserve(count);
    }

    void add(const NFD_Binary::STRING_RECORD &record)
    {
        m_entries.append(Entry{qHash(QString::fromUtf8(record.pszString)), &record});
    }

    void sort()
    {
        std::stable_sort(m_entries.begin(), m_entries.end(), [](const Entry &a, const Entry &b) { return a.hash < b.hash; });
    }

    void match(const QString &value, StringHash hash, const ScanContext &scan, XBinary::PDSTRUCT *pPdStruct) const
    {
        auto it = std::lower_bound(m_entries.cbegin(), m_entries.cend(), hash, [](const Entry &entry, StringHash key) { return entry.hash < key; });
        for (; it != m_entries.cend() && it->hash == hash; ++it) {
            if (pPdStruct && !XBinary::isPdStructNotCanceled(pPdStruct)) break;
            const auto &record = *it->record;
            if (scan.accepts(record.basicInfo) && value == QString::fromUtf8(record.pszString)) {
                scan.recordMatch(record.basicInfo, value);
            }
        }
    }

private:
    QVector<Entry> m_entries;
};

// Without per-phase progress, match each input as it is read instead of storing its hash.
template <typename GetString>
void scanStrings(const ScanContext &scan, const NFD_Binary::STRING_RECORD *records, qint32 count, qint32 inputs, GetString getString, XBinary::PDSTRUCT *progress)
{
    if (inputs <= 0 || count <= 0 || !XBinary::isPdStructNotCanceled(progress)) return;

    StringRecordIndex index(count);
    for (qint32 i = 0; i < count; ++i) {
        if (progress && !XBinary::isPdStructNotCanceled(progress)) return;
        index.add(records[i]);
    }
    index.sort();
    for (qint32 i = 0; i < inputs; ++i) {
        if (progress && !XBinary::isPdStructNotCanceled(progress)) return;
        const QString &value = getString(i);
        index.match(value, qHash(value), scan, progress);
    }
}

template <typename Callback>
bool forEachWithProgress(qint32 nCount, XBinary::PDSTRUCT *pPdStruct, const XBinary::PDSTRUCTLIFETIME &lifetime, Callback process)
{
    const qint32 nIndex = XBinary::reservePdStructRecord(pPdStruct, nCount);
    for (qint32 i = 0; (i < nCount) && XBinary::isPdStructNotCanceled(pPdStruct); ++i) {
        process(i);
        if (!XBinary::setPdStructCurrentIncrementChecked(pPdStruct, nIndex, lifetime)) return false;
    }
    return XBinary::setPdStructFinishedChecked(pPdStruct, nIndex, lifetime);
}

}  // namespace

void NFD_Binary::memoryScan(QMap<XScanEngine::RECORD_NAME, SCANS_STRUCT> *pMapRecords, QIODevice *pDevice, XScanEngine::SCAN_OPTIONS *pOptions, qint64 nOffset,
                            qint64 nSize, SIGNATURE_RECORD *pRecords, qint32 nRecordsSize, XBinary::FT fileType1, XBinary::FT fileType2, BASIC_INFO *pBasicInfo,
                            DETECTTYPE detectType, XBinary::PDSTRUCT *pPdStruct)
{
    if (!nSize) return;

    XBinary binary(pDevice, pOptions->bIsImage);
    const ScanContext scan = {pMapRecords, pBasicInfo, fileType1, fileType2, detectType, nullptr};
    const qint32 nCount = nRecordsSize / static_cast<qint32>(sizeof(SIGNATURE_RECORD));

    for (qint32 i = 0; (i < nCount) && XBinary::isPdStructNotCanceled(pPdStruct); ++i) {
        const SIGNATURE_RECORD &record = pRecords[i];
        if (!scan.accepts(record.basicInfo)) continue;

        const qint64 nFound = binary.find_signature(&pBasicInfo->memoryMap, nOffset, nSize, record.pszSignature, nullptr, pPdStruct);
        if (nFound != -1) {
            scan.recordMatch(record.basicInfo, record.pszSignature, nFound);
        }
    }
}

void NFD_Binary::signatureScan(QMap<XScanEngine::RECORD_NAME, SCANS_STRUCT> *pMapRecords, const QString &sSignature, SIGNATURE_RECORD *pRecords, qint32 nRecordsSize,
                               XBinary::FT fileType1, XBinary::FT fileType2, BASIC_INFO *pBasicInfo, DETECTTYPE detectType, XBinary::PDSTRUCT *pPdStruct)
{
    const ScanContext scan = {pMapRecords, pBasicInfo, fileType1, fileType2, detectType, "SIGNATURE"};
    const qint32 nCount = nRecordsSize / static_cast<qint32>(sizeof(SIGNATURE_RECORD));

    for (qint32 i = 0; (i < nCount) && XBinary::isPdStructNotCanceled(pPdStruct); ++i) {
        const SIGNATURE_RECORD &record = pRecords[i];
        if (scan.accepts(record.basicInfo) && XBinary::compareSignatureStrings(sSignature, record.pszSignature)) {
            scan.recordMatch(record.basicInfo, record.pszSignature);
        }
    }
}

void NFD_Binary::signatureExpScan(XBinary *pXBinary, XBinary::_MEMORY_MAP *pMemoryMap, QMap<XScanEngine::RECORD_NAME, SCANS_STRUCT> *pMapRecords, qint64 nOffset,
                                  SIGNATURE_RECORD *pRecords, qint32 nRecordsSize, XBinary::FT fileType1, XBinary::FT fileType2, BASIC_INFO *pBasicInfo,
                                  DETECTTYPE detectType, XBinary::PDSTRUCT *pPdStruct)
{
    const ScanContext scan = {pMapRecords, pBasicInfo, fileType1, fileType2, detectType, "SIGNATURE EXP"};
    const qint32 nCount = nRecordsSize / static_cast<qint32>(sizeof(SIGNATURE_RECORD));

    for (qint32 i = 0; (i < nCount) && XBinary::isPdStructNotCanceled(pPdStruct); ++i) {
        const SIGNATURE_RECORD &record = pRecords[i];
        if (scan.accepts(record.basicInfo) && pXBinary->compareSignature(pMemoryMap, record.pszSignature, nOffset)) {
            scan.recordMatch(record.basicInfo, record.pszSignature);
        }
    }
}

void NFD_Binary::PE_resourcesScan(QMap<XScanEngine::RECORD_NAME, SCANS_STRUCT> *pMapRecords, QList<XPE::RESOURCE_RECORD> *pListResources, PE_RESOURCES_RECORD *pRecords,
                                  qint32 nRecordsSize, XBinary::FT fileType1, XBinary::FT fileType2, BASIC_INFO *pBasicInfo, DETECTTYPE detectType,
                                  XBinary::PDSTRUCT *pPdStruct)
{
    const ScanContext scan = {pMapRecords, pBasicInfo, fileType1, fileType2, detectType, "RESOURCES"};
    const qint32 nCount = nRecordsSize / static_cast<qint32>(sizeof(PE_RESOURCES_RECORD));

    for (qint32 i = 0; (i < nCount) && XBinary::isPdStructNotCanceled(pPdStruct); ++i) {
        const PE_RESOURCES_RECORD &record = pRecords[i];
        if (!scan.accepts(record.basicInfo)) continue;

        bool bPresent = false;
        if (record.bIsString1) {
            if (record.bIsString2) {
                bPresent = XPE::isResourcePresent(record.pszName1, record.pszName2, pListResources);
            } else {
                bPresent = XPE::isResourcePresent(record.pszName1, record.nID2, pListResources);
            }
        } else if (record.bIsString2) {
            bPresent = XPE::isResourcePresent(record.nID1, record.pszName2, pListResources);
        } else {
            bPresent = XPE::isResourcePresent(record.nID1, record.nID2, pListResources);
        }

        if (bPresent) {
            QString sValue;
            if (pBasicInfo->scanOptions.bShowInternalDetects) {
                const QString first = record.bIsString1 ? QString(record.pszName1) : QString::number(record.nID1);
                const QString second = record.bIsString2 ? QString(record.pszName2) : QString::number(record.nID2);
                sValue = QString("%1 %2").arg(first).arg(second);
            }
            scan.recordMatch(record.basicInfo, sValue);
        }
    }
}

void NFD_Binary::constScan(QMap<XScanEngine::RECORD_NAME, SCANS_STRUCT> *pMapRecords, quint64 nCost1, quint64 nCost2, CONST_RECORD *pRecords, qint32 nRecordsSize,
                           XBinary::FT fileType1, XBinary::FT fileType2, BASIC_INFO *pBasicInfo, DETECTTYPE detectType, XBinary::PDSTRUCT *pPdStruct)
{
    const ScanContext scan = {pMapRecords, pBasicInfo, fileType1, fileType2, detectType, "CONST"};
    const qint32 nCount = nRecordsSize / static_cast<qint32>(sizeof(CONST_RECORD));
    const quint64 nWildcard = 0xFFFFFFFF;

    for (qint32 i = 0; (i < nCount) && XBinary::isPdStructNotCanceled(pPdStruct); ++i) {
        const CONST_RECORD &record = pRecords[i];
        // Either position accepts a wildcard, but only a wildcard in the first position replaces an earlier result.
        const bool bReplace = record.nConst1 == nWildcard;
        if (!scan.accepts(record.basicInfo, bReplace)) continue;
        if (!bReplace && (record.nConst1 != nCost1)) continue;
        if ((record.nConst2 != nWildcard) && (record.nConst2 != nCost2)) continue;

        QString sValue;
        if (pBasicInfo->scanOptions.bShowInternalDetects) {
            sValue = QString("%1 %2").arg(XBinary::valueToHex(record.nConst1)).arg(XBinary::valueToHex(record.nConst2));
        }
        scan.recordMatch(record.basicInfo, sValue, 0, bReplace);
    }
}

void NFD_Binary::stringScan(QMap<XScanEngine::RECORD_NAME, SCANS_STRUCT> *pMapRecords, QList<QString> *pListStrings, STRING_RECORD *pRecords, qint32 nRecordsSize,
                            XBinary::FT fileType1, XBinary::FT fileType2, BASIC_INFO *pBasicInfo, DETECTTYPE detectType, XBinary::PDSTRUCT *pPdStruct)
{
    const ScanContext scan = {pMapRecords, pBasicInfo, fileType1, fileType2, detectType, "STRING"};
    const qint32 nStrings = pListStrings->count();
    const qint32 nCount = nRecordsSize / static_cast<qint32>(sizeof(STRING_RECORD));
    if (!pPdStruct) {
        scanStrings(scan, pRecords, nCount, nStrings, [&](qint32 i) -> const QString & { return pListStrings->at(i); }, nullptr);
        return;
    }

    // Cancellation finishes all three progress records. A callback that destroys
    // the progress owner must instead stop the scan before the next record.
    const auto lifetime = XBinary::retainPdStructLifetime(pPdStruct);
    if (!lifetime.isValid()) return;
    if (!nStrings || nCount <= 0 || !XBinary::isPdStructNotCanceled(pPdStruct)) {
        for (qint32 count : {nStrings, nCount, nStrings}) {
            if (!forEachWithProgress(count, pPdStruct, lifetime, [](qint32) {})) return;
        }
        return;
    }

    // Keep the hashed input available for exact comparison across callbacks.
    const QList<QString> strings = *pListStrings;
    QVector<StringHash> hashes;
    hashes.reserve(nStrings);
    const auto hashString = [&](qint32 i) { hashes.append(qHash(strings.at(i))); };
    if (!forEachWithProgress(nStrings, pPdStruct, lifetime, hashString)) return;
    StringRecordIndex index(nCount);
    if (!forEachWithProgress(nCount, pPdStruct, lifetime, [&](qint32 i) { index.add(pRecords[i]); })) return;
    if (XBinary::isPdStructNotCanceled(pPdStruct)) index.sort();
    forEachWithProgress(hashes.size(), pPdStruct, lifetime, [&](qint32 i) { index.match(strings.at(i), hashes.at(i), scan, pPdStruct); });
}

void NFD_Binary::archiveScan(QMap<XScanEngine::RECORD_NAME, SCANS_STRUCT> *pMapRecords, QList<XArchive::RECORD> *pListArchiveRecords, STRING_RECORD *pRecords,
                             qint32 nRecordsSize, XBinary::FT fileType1, XBinary::FT fileType2, BASIC_INFO *pBasicInfo, DETECTTYPE detectType,
                             XBinary::PDSTRUCT *pPdStruct)
{
    const ScanContext scan = {pMapRecords, pBasicInfo, fileType1, fileType2, detectType, "ARCHIVE"};
    const qint32 nArchives = pListArchiveRecords->count();
    const qint32 nCount = nRecordsSize / static_cast<qint32>(sizeof(STRING_RECORD));
    const auto getName = [&](qint32 i) -> const QString & { return pListArchiveRecords->at(i).spInfo.sRecordName; };
    scanStrings(scan, pRecords, nCount, nArchives, getName, pPdStruct);
}

void NFD_Binary::archiveExpScan(QMap<XScanEngine::RECORD_NAME, SCANS_STRUCT> *pMapRecords, QList<XArchive::RECORD> *pListArchiveRecords, STRING_RECORD *pRecords,
                                qint32 nRecordsSize, XBinary::FT fileType1, XBinary::FT fileType2, BASIC_INFO *pBasicInfo, DETECTTYPE detectType,
                                XBinary::PDSTRUCT *pPdStruct)
{
    const ScanContext scan = {pMapRecords, pBasicInfo, fileType1, fileType2, detectType, "ARCHIVE"};
    const qint32 nArchives = pListArchiveRecords->count();
    const qint32 nCount = nRecordsSize / static_cast<qint32>(sizeof(STRING_RECORD));
    if (!nArchives || nCount <= 0 || !XBinary::isPdStructNotCanceled(pPdStruct)) return;

    QVector<QRegularExpression> expressions;
    expressions.reserve(nCount);
    for (qint32 j = 0; j < nCount; ++j) {
        if (!XBinary::isPdStructNotCanceled(pPdStruct)) return;
        expressions.append(QRegularExpression(QString::fromUtf8(pRecords[j].pszString)));
    }

    for (qint32 i = 0; (i < nArchives) && XBinary::isPdStructNotCanceled(pPdStruct); ++i) {
        const QString &sName = pListArchiveRecords->at(i).spInfo.sRecordName;
        for (qint32 j = 0; (j < nCount) && XBinary::isPdStructNotCanceled(pPdStruct); ++j) {
            const STRING_RECORD &record = pRecords[j];
            // The original helper requires a nonempty capture of the whole match.
            if (scan.accepts(record.basicInfo) && expressions.at(j).match(sName).capturedLength() > 0) {
                scan.recordMatch(record.basicInfo, record.pszString);
            }
        }
    }
}
