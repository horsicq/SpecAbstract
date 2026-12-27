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

#include <QRegularExpression>

NFD_Binary::NFD_Binary(XBinary *pBinary, XBinary::FILEPART filePart, const OPTIONS &scanOptions, XBinary::PDSTRUCT *pPdStruct)
    : Binary_Script(pBinary, filePart, scanOptions, pPdStruct)
{
}

NFD_Binary::BASIC_INFO NFD_Binary::_initBasicInfo(XBinary *pBinary, XScanEngine::SCANID parentId, XScanEngine::SCAN_OPTIONS *pOptions, qint64 nOffset,
                                                  XBinary::PDSTRUCT *pPdStruct)
{
    NFD_Binary::BASIC_INFO result = {};

    result.parentId = parentId;
    result.memoryMap = pBinary->getMemoryMap(XBinary::MAPMODE_UNKNOWN, pPdStruct);
    result.sHeaderSignature = pBinary->getSignature(0, 150);
    result.id.nSize = pBinary->getSize();

    result.id.fileType = result.memoryMap.fileType;
    result.id.filePart = parentId.filePart;
    result.id.sUuid = XBinary::generateUUID();
    result.scanOptions = *pOptions;
    result.id.nOffset = nOffset;

    return result;
}

Binary_Script::OPTIONS NFD_Binary::toOptions(const XScanEngine::SCAN_OPTIONS *pScanOptions)
{
    Binary_Script::OPTIONS opts = {};
    opts.bIsDeepScan = pScanOptions->bIsDeepScan;
    opts.bIsHeuristicScan = pScanOptions->bIsHeuristicScan;
    opts.bIsFirstWrapperScan = pScanOptions->bIsFirstWrapperScan;
    opts.bIsAggressiveScan = pScanOptions->bIsAggressiveScan;
    opts.bIsVerbose = pScanOptions->bIsVerbose;
    // Profiling is a runtime tracing option; default to false here
    opts.bIsProfiling = false;
    return opts;
}

void NFD_Binary::handle_Certificates(QIODevice *pDevice, XScanEngine::SCAN_OPTIONS *pOptions, NFD_Binary::BINARYINFO_STRUCT *pBinaryInfo)
{
    XBinary binary(pDevice, pOptions->bIsImage);

    // Windows Authenticode Portable Executable Signature Format
    if ((pBinaryInfo->basic_info.mapHeaderDetects.contains(XScanEngine::RECORD_NAME_WINAUTH)) && (pBinaryInfo->basic_info.id.nSize >= 8)) {
        quint32 nLength = XBinary::hexToUint32(pBinaryInfo->basic_info.sHeaderSignature.mid(0, 8));

        if (nLength >= pBinaryInfo->basic_info.id.nSize) {
            SCANS_STRUCT ss = pBinaryInfo->basic_info.mapHeaderDetects.value(XScanEngine::RECORD_NAME_WINAUTH);
            pBinaryInfo->basic_info.mapResultCertificates.insert(ss.name, NFD_Binary::scansToScan(&(pBinaryInfo->basic_info), &ss));
        }
    }
}

void NFD_Binary::handle_DebugData(QIODevice *pDevice, XScanEngine::SCAN_OPTIONS *pOptions, NFD_Binary::BINARYINFO_STRUCT *pBinaryInfo, XBinary::PDSTRUCT *pPdStruct)
{
    Q_UNUSED(pPdStruct)

    XBinary binary(pDevice, pOptions->bIsImage);

    if ((pBinaryInfo->basic_info.mapHeaderDetects.contains(XScanEngine::RECORD_NAME_MINGW)) && (pBinaryInfo->basic_info.id.nSize >= 8)) {
        // MinGW debug data
        SCANS_STRUCT ss = pBinaryInfo->basic_info.mapHeaderDetects.value(XScanEngine::RECORD_NAME_MINGW);
        pBinaryInfo->basic_info.mapResultDebugData.insert(ss.name, NFD_Binary::scansToScan(&(pBinaryInfo->basic_info), &ss));
    } else if ((pBinaryInfo->basic_info.mapHeaderDetects.contains(XScanEngine::RECORD_NAME_PDBFILELINK)) && (pBinaryInfo->basic_info.id.nSize >= 8)) {
        // PDB File Link
        // TODO more infos
        SCANS_STRUCT ss = pBinaryInfo->basic_info.mapHeaderDetects.value(XScanEngine::RECORD_NAME_PDBFILELINK);
        pBinaryInfo->basic_info.mapResultDebugData.insert(ss.name, NFD_Binary::scansToScan(&(pBinaryInfo->basic_info), &ss));
    }

    if ((pBinaryInfo->basic_info.mapHeaderDetects.contains(XScanEngine::RECORD_NAME_BORLANDDEBUGINFO)) && (pBinaryInfo->basic_info.id.nSize >= 16)) {
        quint16 nSignature = binary.read_uint16(0);

        if (nSignature == 0x52FB) {
            SCANS_STRUCT ss = NFD_Binary::getScansStruct(0, XBinary::FT_BINARY, XScanEngine::RECORD_TYPE_DEBUGDATA, XScanEngine::RECORD_NAME_BORLANDDEBUGINFO, "", "", 0);

            quint8 nMajor = binary.read_uint8(3);
            quint8 nMinor = binary.read_uint8(2);
            quint16 nNumberOfSymbols = binary.read_uint16(0xE);
            double dVersion = nMajor + (double)nMinor / 100.0;

            ss.type = XScanEngine::RECORD_TYPE_DEBUGDATA;
            ss.name = XScanEngine::RECORD_NAME_BORLANDDEBUGINFO;
            ss.sVersion = QString::number(dVersion, 'f', 2);
            ss.sInfo = "TDS";

            if (nNumberOfSymbols) {
                ss.sInfo = XBinary::appendComma(ss.sInfo, QString("%1 symbols").arg(nNumberOfSymbols));
            }

            pBinaryInfo->basic_info.mapResultDebugData.insert(ss.name, NFD_Binary::scansToScan(&(pBinaryInfo->basic_info), &ss));
        } else {
            SCANS_STRUCT ss = pBinaryInfo->basic_info.mapHeaderDetects.value(XScanEngine::RECORD_NAME_BORLANDDEBUGINFO);
            pBinaryInfo->basic_info.mapResultDebugData.insert(ss.name, NFD_Binary::scansToScan(&(pBinaryInfo->basic_info), &ss));
        }
    }
    if (binary.getSize() > 16) {
        // unsigned_16     signature;      /* == 0x8386                    */
        // unsigned_8      exe_major_ver;  /* == 2 or 3                    */
        // unsigned_8      exe_minor_ver;  /* == 0                         */
        // unsigned_8      obj_major_ver;  /* == 1                         */
        // unsigned_8      obj_minor_ver;  /* == 1                         */
        // unsigned_16     lang_size;
        // unsigned_16     segment_size;
        // unsigned_32     debug_size;
        // TODO more
        if (binary.read_uint16(binary.getSize() - 14) == 0x8386) {
            qint64 nHeaderOffset = binary.getSize() - 14;
            quint8 exe_major_ver = binary.read_uint16(nHeaderOffset + 2);
            quint8 exe_minor_ver = binary.read_uint16(nHeaderOffset + 3);
            // quint8 obj_major_ver = binary.read_uint16(nHeaderOffset + 4);
            // quint8 obj_minor_ver = binary.read_uint16(nHeaderOffset + 5);
            // quint16 nLangSize = binary.read_uint16(nHeaderOffset + 6);
            // quint16 nSegmentSize = binary.read_uint16(nHeaderOffset + 8);
            quint32 nDebugSize = binary.read_uint32(nHeaderOffset + 10);

            qint64 nDebugOffset = binary.getSize() - nDebugSize;

            if (nDebugOffset >= 0) {
                // TODO Language
                // https://github.com/open-watcom/open-watcom-v2/blob/e7d0bef544987dd0429f547a2119e0c9d9472770/bld/exedump/c/wdwarf.c#L132
                SCANS_STRUCT ss =
                    NFD_Binary::getScansStruct(0, XBinary::FT_BINARY, XScanEngine::RECORD_TYPE_DEBUGDATA, XScanEngine::RECORD_NAME_WATCOMDEBUGINFO, "", "", 0);
                ss.sVersion = QString("%1.%2").arg(QString::number(exe_major_ver)).arg(QString::number(exe_minor_ver));
                ss.sInfo = QString("0x%1 bytes").arg(XBinary::valueToHexEx(nDebugSize));

                pBinaryInfo->basic_info.mapResultDebugData.insert(ss.name, NFD_Binary::scansToScan(&(pBinaryInfo->basic_info), &ss));
            }
        }
    }

    if (binary.getSize() > 16) {
        if (binary.read_uint16(binary.getSize() - 8) == 0x424E) {
            QString sSignature = binary.read_ansiString(binary.getSize() - 8, 4);

            if ((sSignature == "NB05") || (sSignature == "NB07") || (sSignature == "NB08") || (sSignature == "NB09") || (sSignature == "NB10") ||
                (sSignature == "NB11")) {
                qint64 nHeaderOffset = binary.getSize() - 8;
                quint32 nDebugSize = binary.read_uint32(nHeaderOffset + 4);

                qint64 nDebugOffset = binary.getSize() - nDebugSize;

                if (nDebugOffset >= 0) {
                    SCANS_STRUCT ss =
                        NFD_Binary::getScansStruct(0, XBinary::FT_BINARY, XScanEngine::RECORD_TYPE_DEBUGDATA, XScanEngine::RECORD_NAME_CODEVIEWDEBUGINFO, "", "", 0);
                    ss.sVersion = "4.0";
                    ss.sInfo = QString("0x%1 bytes").arg(XBinary::valueToHexEx(nDebugSize));

                    pBinaryInfo->basic_info.mapResultDebugData.insert(ss.name, NFD_Binary::scansToScan(&(pBinaryInfo->basic_info), &ss));
                }
            }
        }
    }

    if (binary.getSize() > 16) {
        if (binary.read_uint32(binary.getSize() - 16) == 0x534954) {
            // typedef struct {
            //     unsigned_32 signature;
            //     unsigned_32 vendor;
            //     unsigned_32 type;
            //     unsigned_32 size;
            // } TISTrailer;

            qint64 nHeaderOffset = binary.getSize() - 16;

            quint32 nVendor = binary.read_uint32(nHeaderOffset + 4);
            quint32 nType = binary.read_uint32(nHeaderOffset + 8);
            quint32 nDebugSize = binary.read_uint32(nHeaderOffset + 12);

            if ((nVendor == 0) && (nType == 0)) {
                qint64 nDebugOffset = nHeaderOffset - nDebugSize;

                if (nDebugOffset >= 0) {
                    VI_STRUCT viStruct = NFD_Binary::get_DWRAF_vi(pDevice, pOptions, nDebugOffset, binary.getSize() - nDebugOffset, pPdStruct);

                    if (viStruct.bIsValid) {
                        SCANS_STRUCT ssDebugInfo =
                            NFD_Binary::getScansStruct(0, XBinary::FT_BINARY, XScanEngine::RECORD_TYPE_DEBUGDATA, XScanEngine::RECORD_NAME_DWARFDEBUGINFO, "", "", 0);
                        ssDebugInfo.sVersion = viStruct.sVersion;
                        ssDebugInfo.sInfo = QString("0x%1 bytes").arg(XBinary::valueToHexEx(nDebugSize));
                        ssDebugInfo.sInfo = XBinary::appendComma(ssDebugInfo.sInfo, "Watcom");

                        pBinaryInfo->basic_info.mapResultDebugData.insert(ssDebugInfo.name, NFD_Binary::scansToScan(&(pBinaryInfo->basic_info), &ssDebugInfo));
                    }
                }
            }
        }
    }
}

namespace {

struct HeaderRule {
    XScanEngine::RECORD_NAME name;
    qint64 minimumSize;
};

// Header maps are sorted by record ID. Each detector has a different priority
// order, and must stop at its first eligible header even if validation fails.
template <size_t N>
XScanEngine::RECORD_NAME firstHeader(const NFD_Binary::BASIC_INFO &info, const HeaderRule (&rules)[N])
{
    for (const HeaderRule &rule : rules) {
        if (info.id.nSize >= rule.minimumSize && info.mapHeaderDetects.contains(rule.name)) return rule.name;
    }
    return XScanEngine::RECORD_NAME_UNKNOWN;
}

bool readFormatDetails(XBinary &binary, NFD_Binary::BASIC_INFO &info, XScanEngine::RECORD_NAME header, NFD_Binary::SCANS_STRUCT &record)
{
    switch (header) {
        case XScanEngine::RECORD_NAME_PDF: record.sVersion = XBinary::hexToString(info.sHeaderSignature.mid(10, 6)); break;
        case XScanEngine::RECORD_NAME_MICROSOFTCOMPOUND: {
            const quint16 sub1 = binary.read_uint16(0x200);
            const quint16 sub2 = binary.read_uint16(0x1000);
            if (sub1 == 0 && sub2 == 0xFFFD) {
                record.type = XScanEngine::RECORD_TYPE_INSTALLER;
                record.name = XScanEngine::RECORD_NAME_MICROSOFTINSTALLER;
                record.sVersion = "";
                record.sInfo = "";
            } else if (sub1 == 0xA5EC) {
                record.type = XScanEngine::RECORD_TYPE_FORMAT;
                record.name = XScanEngine::RECORD_NAME_MICROSOFTOFFICEWORD;
                record.sVersion = "97-2003";
                record.sInfo = "";
            }
            break;
        }
        case XScanEngine::RECORD_NAME_JAVACOMPILEDCLASS: {
            const quint16 minor = binary.read_uint16(4, true);
            const quint16 major = binary.read_uint16(6, true);
            if (!major) return false;
            record.sVersion = XJavaClass::_getJDKVersion(major, minor);
            return !record.sVersion.isEmpty();
        }
        case XScanEngine::RECORD_NAME_COFF: {
            const qint64 offset = binary.read_uint32(72, true) + 58;
            QString arch;
            if (binary.compareSignature(&info.memoryMap, "600A4C01", offset)) arch = "I386";
            if (binary.compareSignature(&info.memoryMap, "600A6486", offset)) arch = "AMD64";
            if (binary.compareSignature(&info.memoryMap, "600A0000FFFF....4C01", offset)) arch = "I386";
            if (binary.compareSignature(&info.memoryMap, "600A0000FFFF....6486", offset)) arch = "AMD64";
            if (arch.isEmpty()) return false;
            record.sInfo = arch;
            break;
        }
        case XScanEngine::RECORD_NAME_DEX: record.sVersion = XBinary::hexToString(info.sHeaderSignature.mid(8, 6)); break;
        case XScanEngine::RECORD_NAME_SWF: record.sVersion = QString("%1").arg(binary.read_uint8(3)); break;
        default: break;
    }
    return true;
}

}  // namespace

void NFD_Binary::handle_Formats(QIODevice *pDevice, XScanEngine::SCAN_OPTIONS *pOptions, NFD_Binary::BINARYINFO_STRUCT *pBinaryInfo)
{
    // The container reader validates ar members and distinguishes Debian packages.
    static const HeaderRule rules[] = {
        {XScanEngine::RECORD_NAME_PDF, 8},
        {XScanEngine::RECORD_NAME_MICROSOFTCOMPOUND, 8},
        {XScanEngine::RECORD_NAME_MICROSOFTCOMPILEDHTMLHELP, 8},
        {XScanEngine::RECORD_NAME_AUTOIT, 8},
        {XScanEngine::RECORD_NAME_RTF, 8},
        {XScanEngine::RECORD_NAME_LUACOMPILED, 8},
        {XScanEngine::RECORD_NAME_JAVACOMPILEDCLASS, 8},
        {XScanEngine::RECORD_NAME_COFF, 76},
        {XScanEngine::RECORD_NAME_DEX, 8},
        {XScanEngine::RECORD_NAME_SWF, 8},
        {XScanEngine::RECORD_NAME_MICROSOFTWINHELP, 8},
        {XScanEngine::RECORD_NAME_MP3, 8},
        {XScanEngine::RECORD_NAME_MP4, 8},
        {XScanEngine::RECORD_NAME_WINDOWSMEDIA, 8},
        {XScanEngine::RECORD_NAME_FLASHVIDEO, 8},
        {XScanEngine::RECORD_NAME_WAV, 8},
        {XScanEngine::RECORD_NAME_AU, 8},
        {XScanEngine::RECORD_NAME_AVI, 8},
        {XScanEngine::RECORD_NAME_WEBP, 8},
        {XScanEngine::RECORD_NAME_TTF, 8},
        {XScanEngine::RECORD_NAME_ANDROIDARSC, 8},
        {XScanEngine::RECORD_NAME_ANDROIDXML, 8},
    };
    XBinary binary(pDevice, pOptions->bIsImage);
    BASIC_INFO &info = pBinaryInfo->basic_info;
    if (info.id.nSize == 0) {
        auto record = getScansStruct(0, XBinary::FT_BINARY, XScanEngine::RECORD_TYPE_FORMAT, XScanEngine::RECORD_NAME_EMPTYFILE, "", "", 0);
        info.mapResultFormats.insert(record.name, scansToScan(&info, &record));
    } else {
        const auto header = firstHeader(info, rules);
        if (header != XScanEngine::RECORD_NAME_UNKNOWN) {
            SCANS_STRUCT record = info.mapHeaderDetects.value(header);
            if (readFormatDetails(binary, info, header, record)) {
                info.mapResultFormats.insert(record.name, scansToScan(&info, &record));
            }
        }
    }

    // ISO may coexist with a format identified at the start of the file.
    if (info.id.nSize >= 0x8010 && binary.compareSignature("01'CD001'01", 0x8000)) {
        auto record = getScansStruct(0, XBinary::FT_BINARY, XScanEngine::RECORD_TYPE_FORMAT, XScanEngine::RECORD_NAME_ISO9660, "", "", 0);
        info.mapResultFormats.insert(record.name, scansToScan(&info, &record));
    }
}

void NFD_Binary::handle_Databases(QIODevice *pDevice, XScanEngine::SCAN_OPTIONS *pOptions, NFD_Binary::BINARYINFO_STRUCT *pBinaryInfo)
{
    XBinary binary(pDevice, pOptions->bIsImage);

    if ((pBinaryInfo->basic_info.mapHeaderDetects.contains(XScanEngine::RECORD_NAME_PDB)) && (pBinaryInfo->basic_info.id.nSize >= 32)) {
        // PDB
        SCANS_STRUCT ss = pBinaryInfo->basic_info.mapHeaderDetects.value(XScanEngine::RECORD_NAME_PDB);
        pBinaryInfo->basic_info.mapResultDatabases.insert(ss.name, NFD_Binary::scansToScan(&(pBinaryInfo->basic_info), &ss));
    } else if ((pBinaryInfo->basic_info.mapHeaderDetects.contains(XScanEngine::RECORD_NAME_MICROSOFTLINKERDATABASE)) && (pBinaryInfo->basic_info.id.nSize >= 32)) {
        // Microsoft Linker Database
        SCANS_STRUCT ss = pBinaryInfo->basic_info.mapHeaderDetects.value(XScanEngine::RECORD_NAME_MICROSOFTLINKERDATABASE);
        //        ss.sVersion=QString("%1.%2").arg(QBinary::hexToString(pBinaryInfo->basic_info.sHeaderSignature.mid(32*2,4))).arg(QBinary::hexToString(pBinaryInfo->basic_info.sHeaderSignature.mid(34*2,4)));
        pBinaryInfo->basic_info.mapResultDatabases.insert(ss.name, NFD_Binary::scansToScan(&(pBinaryInfo->basic_info), &ss));
    } else if ((pBinaryInfo->basic_info.mapHeaderDetects.contains(XScanEngine::RECORD_NAME_MICROSOFTACCESS)) && (pBinaryInfo->basic_info.id.nSize >= 128)) {
        // Microsoft Access Database
        SCANS_STRUCT ss = pBinaryInfo->basic_info.mapHeaderDetects.value(XScanEngine::RECORD_NAME_MICROSOFTACCESS);

        quint32 nVersion = binary.read_int32(0x14);

        switch (nVersion) {
            case 0x0000: ss.sVersion = "JET3"; break;  // TODO
            case 0x0001: ss.sVersion = "JET4"; break;  // TODO
            case 0x0002: ss.sVersion = "2007"; break;
            case 0x0103: ss.sVersion = "2010"; break;
        }

        pBinaryInfo->basic_info.mapResultDatabases.insert(ss.name, NFD_Binary::scansToScan(&(pBinaryInfo->basic_info), &ss));
    }
}

void NFD_Binary::handle_Images(QIODevice *pDevice, XScanEngine::SCAN_OPTIONS *pOptions, NFD_Binary::BINARYINFO_STRUCT *pBinaryInfo)
{
    XBinary binary(pDevice, pOptions->bIsImage);

    if ((pBinaryInfo->basic_info.mapHeaderDetects.contains(XScanEngine::RECORD_NAME_JPEG)) && (pBinaryInfo->basic_info.id.nSize >= 8)) {
        // JPEG
        pBinaryInfo->basic_info.id.fileType = XBinary::FT_IMAGE;
        SCANS_STRUCT ss = pBinaryInfo->basic_info.mapHeaderDetects.value(XScanEngine::RECORD_NAME_JPEG);
        quint32 nMajor = pBinaryInfo->basic_info.sHeaderSignature.mid(11 * 2, 2).toUInt(nullptr, 16);
        quint32 nMinor = pBinaryInfo->basic_info.sHeaderSignature.mid(12 * 2, 2).toUInt(nullptr, 16);
        ss.sVersion = QString("%1.%2").arg(nMajor).arg(nMinor, 2, 10, QChar('0'));
        pBinaryInfo->basic_info.mapResultImages.insert(ss.name, NFD_Binary::scansToScan(&(pBinaryInfo->basic_info), &ss));
    } else if ((pBinaryInfo->basic_info.mapHeaderDetects.contains(XScanEngine::RECORD_NAME_GIF)) && (pBinaryInfo->basic_info.id.nSize >= 8)) {
        // GIF
        pBinaryInfo->basic_info.id.fileType = XBinary::FT_IMAGE;
        SCANS_STRUCT ss = pBinaryInfo->basic_info.mapHeaderDetects.value(XScanEngine::RECORD_NAME_GIF);
        // TODO Version
        pBinaryInfo->basic_info.mapResultImages.insert(ss.name, NFD_Binary::scansToScan(&(pBinaryInfo->basic_info), &ss));
    } else if ((pBinaryInfo->basic_info.mapHeaderDetects.contains(XScanEngine::RECORD_NAME_TIFF)) && (pBinaryInfo->basic_info.id.nSize >= 8)) {
        // TIFF
        pBinaryInfo->basic_info.id.fileType = XBinary::FT_IMAGE;
        SCANS_STRUCT ss = pBinaryInfo->basic_info.mapHeaderDetects.value(XScanEngine::RECORD_NAME_TIFF);
        // More information
        pBinaryInfo->basic_info.mapResultImages.insert(ss.name, NFD_Binary::scansToScan(&(pBinaryInfo->basic_info), &ss));
    } else if ((pBinaryInfo->basic_info.mapHeaderDetects.contains(XScanEngine::RECORD_NAME_WINDOWSICON)) && (pBinaryInfo->basic_info.id.nSize >= 20)) {
        // Windows Icon
        // TODO more information
        pBinaryInfo->basic_info.id.fileType = XBinary::FT_IMAGE;
        SCANS_STRUCT ss = pBinaryInfo->basic_info.mapHeaderDetects.value(XScanEngine::RECORD_NAME_WINDOWSICON);
        pBinaryInfo->basic_info.mapResultImages.insert(ss.name, NFD_Binary::scansToScan(&(pBinaryInfo->basic_info), &ss));
    } else if ((pBinaryInfo->basic_info.mapHeaderDetects.contains(XScanEngine::RECORD_NAME_WINDOWSCURSOR)) && (pBinaryInfo->basic_info.id.nSize >= 20)) {
        // Windows Cursor
        // TODO more information
        SCANS_STRUCT ss = pBinaryInfo->basic_info.mapHeaderDetects.value(XScanEngine::RECORD_NAME_WINDOWSCURSOR);
        pBinaryInfo->basic_info.mapResultImages.insert(ss.name, NFD_Binary::scansToScan(&(pBinaryInfo->basic_info), &ss));
    } else if ((pBinaryInfo->basic_info.mapHeaderDetects.contains(XScanEngine::RECORD_NAME_WINDOWSBITMAP)) && (pBinaryInfo->basic_info.id.nSize >= 40)) {
        // Windows Bitmap
        // TODO more information
        pBinaryInfo->basic_info.id.fileType = XBinary::FT_IMAGE;
        quint32 _nSize = qFromBigEndian(pBinaryInfo->basic_info.sHeaderSignature.mid(2 * 2, 8).toUInt(nullptr, 16));
        if (pBinaryInfo->basic_info.id.nSize >= _nSize) {
            QString sVersion;

            switch (qFromBigEndian(pBinaryInfo->basic_info.sHeaderSignature.mid(14 * 2, 8).toUInt(nullptr, 16))) {
                case 40: sVersion = "3"; break;
                case 108: sVersion = "4"; break;
                case 124: sVersion = "5"; break;
            }

            if (sVersion != "") {
                SCANS_STRUCT ss = pBinaryInfo->basic_info.mapHeaderDetects.value(XScanEngine::RECORD_NAME_WINDOWSBITMAP);
                ss.sVersion = sVersion;
                pBinaryInfo->basic_info.mapResultImages.insert(ss.name, NFD_Binary::scansToScan(&(pBinaryInfo->basic_info), &ss));
            }
        }
    } else if ((pBinaryInfo->basic_info.mapHeaderDetects.contains(XScanEngine::RECORD_NAME_PNG)) && (pBinaryInfo->basic_info.id.nSize >= 8)) {
        // PNG
        // TODO options
        pBinaryInfo->basic_info.id.fileType = XBinary::FT_IMAGE;
        SCANS_STRUCT ss = pBinaryInfo->basic_info.mapHeaderDetects.value(XScanEngine::RECORD_NAME_PNG);

        ss.sInfo = QString("%1x%2").arg(binary.read_uint32(16, true)).arg(binary.read_uint32(20, true));

        pBinaryInfo->basic_info.mapResultImages.insert(ss.name, NFD_Binary::scansToScan(&(pBinaryInfo->basic_info), &ss));
    } else if ((pBinaryInfo->basic_info.mapHeaderDetects.contains(XScanEngine::RECORD_NAME_DJVU)) && (pBinaryInfo->basic_info.id.nSize >= 8)) {
        // DJVU
        // TODO options
        pBinaryInfo->basic_info.id.fileType = XBinary::FT_IMAGE;
        SCANS_STRUCT ss = pBinaryInfo->basic_info.mapHeaderDetects.value(XScanEngine::RECORD_NAME_DJVU);
        pBinaryInfo->basic_info.mapResultImages.insert(ss.name, NFD_Binary::scansToScan(&(pBinaryInfo->basic_info), &ss));
    }
}

void NFD_Binary::handle_InstallerData(QIODevice *pDevice, XScanEngine::SCAN_OPTIONS *pOptions, NFD_Binary::BINARYINFO_STRUCT *pBinaryInfo)
{
    static const HeaderRule rules[] = {
        {XScanEngine::RECORD_NAME_INNOSETUP, 8},
        {XScanEngine::RECORD_NAME_INSTALLANYWHERE, 8},
        {XScanEngine::RECORD_NAME_GHOSTINSTALLER, 8},
        {XScanEngine::RECORD_NAME_NSIS, 8},
        {XScanEngine::RECORD_NAME_SIXXPACK, 8},
        {XScanEngine::RECORD_NAME_THINSTALL, 8},
        {XScanEngine::RECORD_NAME_SMARTINSTALLMAKER, 30},
        {XScanEngine::RECORD_NAME_TARMAINSTALLER, 20},
        {XScanEngine::RECORD_NAME_CLICKTEAM, 20},
        {XScanEngine::RECORD_NAME_QTINSTALLER, 20},
        {XScanEngine::RECORD_NAME_ADVANCEDINSTALLER, 20},
        {XScanEngine::RECORD_NAME_OPERA, 20},
        {XScanEngine::RECORD_NAME_GPINSTALL, 20},
        {XScanEngine::RECORD_NAME_AVASTANTIVIRUS, 20},
        {XScanEngine::RECORD_NAME_INSTALLSHIELD, 8},
        {XScanEngine::RECORD_NAME_SETUPFACTORY, 8},
        {XScanEngine::RECORD_NAME_ACTUALINSTALLER, 8},
        {XScanEngine::RECORD_NAME_INSTALL4J, 8},
        {XScanEngine::RECORD_NAME_VMWARE, 8},
        {XScanEngine::RECORD_NAME_NOSINSTALLER, 8},
    };
    XBinary binary(pDevice, pOptions->bIsImage);
    BASIC_INFO &info = pBinaryInfo->basic_info;
    const auto header = firstHeader(info, rules);
    if (header == XScanEngine::RECORD_NAME_UNKNOWN) return;

    SCANS_STRUCT record = info.mapHeaderDetects.value(header);
    if (header == XScanEngine::RECORD_NAME_SMARTINSTALLMAKER) {
        record.sVersion = XBinary::hexToString(info.sHeaderSignature.mid(46, 14));
    }
    info.mapResultInstallerData.insert(record.name, scansToScan(&info, &record));
}

void NFD_Binary::handle_ProtectorData(QIODevice *pDevice, XScanEngine::SCAN_OPTIONS *pOptions, NFD_Binary::BINARYINFO_STRUCT *pBinaryInfo)
{
    static const HeaderRule rules[] = {
        {XScanEngine::RECORD_NAME_FISHNET, 8},
        {XScanEngine::RECORD_NAME_XENOCODE, 8},
        {XScanEngine::RECORD_NAME_MOLEBOXULTRA, 8},
        {XScanEngine::RECORD_NAME_1337EXECRYPTER, 8},
        {XScanEngine::RECORD_NAME_ACTIVEMARK, 8},
        {XScanEngine::RECORD_NAME_AGAINNATIVITYCRYPTER, 8},
        {XScanEngine::RECORD_NAME_ARCRYPT, 8},
        {XScanEngine::RECORD_NAME_NOXCRYPT, 8},
        {XScanEngine::RECORD_NAME_FASTFILECRYPT, 8},
        {XScanEngine::RECORD_NAME_LIGHTNINGCRYPTERSCANTIME, 8},
        {XScanEngine::RECORD_NAME_ZELDACRYPT, 8},
        {XScanEngine::RECORD_NAME_WOUTHRSEXECRYPTER, 8},
        {XScanEngine::RECORD_NAME_WLCRYPT, 8},
        {XScanEngine::RECORD_NAME_DOTNETSHRINK, 8},
        {XScanEngine::RECORD_NAME_SPOONSTUDIO, 8},
        {XScanEngine::RECORD_NAME_SECUROM, 30},
        {XScanEngine::RECORD_NAME_SERGREENAPPACKER, 30},
    };
    XBinary binary(pDevice, pOptions->bIsImage);
    BASIC_INFO &info = pBinaryInfo->basic_info;
    const auto header = firstHeader(info, rules);
    if (header == XScanEngine::RECORD_NAME_UNKNOWN) return;

    SCANS_STRUCT record = info.mapHeaderDetects.value(header);
    if (header == XScanEngine::RECORD_NAME_SECUROM) {
        record.sVersion = binary.read_ansiString(8);
    }
    info.mapResultProtectorData.insert(record.name, scansToScan(&info, &record));
}

void NFD_Binary::handle_LibraryData(QIODevice *pDevice, XScanEngine::SCAN_OPTIONS *pOptions, NFD_Binary::BINARYINFO_STRUCT *pBinaryInfo)
{
    XBinary binary(pDevice, pOptions->bIsImage);
    bool bIsText = pBinaryInfo->bIsPlainText || (pBinaryInfo->unicodeType != XBinary::UNICODE_TYPE_NONE) || pBinaryInfo->bIsUTF8;

    if ((!bIsText) && (pBinaryInfo->basic_info.mapHeaderDetects.contains(XScanEngine::RECORD_NAME_SHELL)) && (pBinaryInfo->basic_info.id.nSize >= 8)) {
        QString sString = binary.read_ansiString(0);

        if (sString.contains("python")) {
            SCANS_STRUCT ss = NFD_Binary::getScansStruct(0, XBinary::FT_BINARY, XScanEngine::RECORD_TYPE_LIBRARY, XScanEngine::RECORD_NAME_PYTHON, "", "", 0);
            pBinaryInfo->basic_info.mapResultLibraryData.insert(ss.name, NFD_Binary::scansToScan(&(pBinaryInfo->basic_info), &ss));
        }
    }
}

void NFD_Binary::handle_Resources(QIODevice *pDevice, XScanEngine::SCAN_OPTIONS *pOptions, NFD_Binary::BINARYINFO_STRUCT *pBinaryInfo)
{
    XBinary binary(pDevice, pOptions->bIsImage);

    if ((pBinaryInfo->basic_info.mapHeaderDetects.contains(XScanEngine::RECORD_NAME_RESOURCE_VERSIONINFO)) && (pBinaryInfo->basic_info.id.nSize >= 30)) {
        SCANS_STRUCT ss = pBinaryInfo->basic_info.mapHeaderDetects.value(XScanEngine::RECORD_NAME_RESOURCE_VERSIONINFO);
        // TODO
        pBinaryInfo->basic_info.mapResultResources.insert(ss.name, NFD_Binary::scansToScan(&(pBinaryInfo->basic_info), &ss));
    } else if ((pBinaryInfo->basic_info.mapHeaderDetects.contains(XScanEngine::RECORD_NAME_BITMAPINFOHEADER)) && (pBinaryInfo->basic_info.id.nSize >= 30)) {
        SCANS_STRUCT ss = pBinaryInfo->basic_info.mapHeaderDetects.value(XScanEngine::RECORD_NAME_BITMAPINFOHEADER);

        ss.sInfo = QString("%1x%2").arg(binary.read_uint32(4)).arg(binary.read_uint32(8));
        // TODO
        pBinaryInfo->basic_info.mapResultResources.insert(ss.name, NFD_Binary::scansToScan(&(pBinaryInfo->basic_info), &ss));
    } else if (pBinaryInfo->basic_info.mapHeaderDetects.contains(XScanEngine::RECORD_NAME_RESOURCE_STRINGTABLE)) {
        SCANS_STRUCT ss = pBinaryInfo->basic_info.mapHeaderDetects.value(XScanEngine::RECORD_NAME_RESOURCE_STRINGTABLE);

        pBinaryInfo->basic_info.mapResultResources.insert(ss.name, NFD_Binary::scansToScan(&(pBinaryInfo->basic_info), &ss));
    } else if (pBinaryInfo->basic_info.mapHeaderDetects.contains(XScanEngine::RECORD_NAME_RESOURCE_DIALOG)) {
        SCANS_STRUCT ss = pBinaryInfo->basic_info.mapHeaderDetects.value(XScanEngine::RECORD_NAME_RESOURCE_DIALOG);

        pBinaryInfo->basic_info.mapResultResources.insert(ss.name, NFD_Binary::scansToScan(&(pBinaryInfo->basic_info), &ss));
    } else if (pBinaryInfo->basic_info.mapHeaderDetects.contains(XScanEngine::RECORD_NAME_RESOURCE_ICON)) {
        SCANS_STRUCT ss = pBinaryInfo->basic_info.mapHeaderDetects.value(XScanEngine::RECORD_NAME_RESOURCE_ICON);

        pBinaryInfo->basic_info.mapResultResources.insert(ss.name, NFD_Binary::scansToScan(&(pBinaryInfo->basic_info), &ss));
    } else if (pBinaryInfo->basic_info.mapHeaderDetects.contains(XScanEngine::RECORD_NAME_RESOURCE_CURSOR)) {
        SCANS_STRUCT ss = pBinaryInfo->basic_info.mapHeaderDetects.value(XScanEngine::RECORD_NAME_RESOURCE_CURSOR);

        pBinaryInfo->basic_info.mapResultResources.insert(ss.name, NFD_Binary::scansToScan(&(pBinaryInfo->basic_info), &ss));
    } else if (pBinaryInfo->basic_info.mapHeaderDetects.contains(XScanEngine::RECORD_NAME_RESOURCE_MENU)) {
        SCANS_STRUCT ss = pBinaryInfo->basic_info.mapHeaderDetects.value(XScanEngine::RECORD_NAME_RESOURCE_MENU);

        pBinaryInfo->basic_info.mapResultResources.insert(ss.name, NFD_Binary::scansToScan(&(pBinaryInfo->basic_info), &ss));
    }
}

void NFD_Binary::handle_SFXData(QIODevice *pDevice, XScanEngine::SCAN_OPTIONS *pOptions, NFD_Binary::BINARYINFO_STRUCT *pBinaryInfo)
{
    XBinary binary(pDevice, pOptions->bIsImage);

    if ((binary.getSize() >= 64) && (binary.read_uint8(0) == '#') && (binary.read_uint8(1) == '!')) {
        QString sHeader = binary.read_ansiString(0, qMin(binary.getSize(), (qint64)16384));
        QRegularExpression versionExpression("(?:ms_version\\s*=\\s*\"?([0-9.]+)\"?|makeself version\\s+([0-9.]+))", QRegularExpression::CaseInsensitiveOption);
        QRegularExpressionMatch versionMatch = versionExpression.match(sHeader);

        if (versionMatch.hasMatch() || sHeader.contains("ms_version=", Qt::CaseInsensitive)) {
            QString sVersion = versionMatch.captured(1);

            if (sVersion.isEmpty()) {
                sVersion = versionMatch.captured(2);
            }

            SCANS_STRUCT ss = NFD_Binary::getScansStruct(0, XBinary::FT_BINARY, XScanEngine::RECORD_TYPE_SFX, XScanEngine::RECORD_NAME_UNKNOWN, sVersion, "", 0);
            ss.sType = "sfx";
            ss.sName = "Makeself SFX archive";
            pBinaryInfo->basic_info.mapResultSFX.insert(ss.name, NFD_Binary::scansToScan(&(pBinaryInfo->basic_info), &ss));
        }
    }

    if ((pBinaryInfo->basic_info.mapHeaderDetects.contains(XScanEngine::RECORD_NAME_WINRAR)) && (pBinaryInfo->basic_info.id.nSize >= 20)) {
        SCANS_STRUCT ss = pBinaryInfo->basic_info.mapHeaderDetects.value(XScanEngine::RECORD_NAME_WINRAR);
        pBinaryInfo->basic_info.mapResultSFXData.insert(ss.name, NFD_Binary::scansToScan(&(pBinaryInfo->basic_info), &ss));
    } else if ((pBinaryInfo->basic_info.mapHeaderDetects.contains(XScanEngine::RECORD_NAME_SQUEEZSFX)) && (pBinaryInfo->basic_info.id.nSize >= 20)) {
        SCANS_STRUCT ss = pBinaryInfo->basic_info.mapHeaderDetects.value(XScanEngine::RECORD_NAME_SQUEEZSFX);
        pBinaryInfo->basic_info.mapResultSFXData.insert(ss.name, NFD_Binary::scansToScan(&(pBinaryInfo->basic_info), &ss));
    } else if ((pBinaryInfo->basic_info.mapHeaderDetects.contains(XScanEngine::RECORD_NAME_7Z)) && (pBinaryInfo->basic_info.id.nSize >= 20)) {
        SCANS_STRUCT ss = pBinaryInfo->basic_info.mapHeaderDetects.value(XScanEngine::RECORD_NAME_7Z);

        if (ss.type == XScanEngine::RECORD_TYPE_SFXDATA) {
            pBinaryInfo->basic_info.mapResultSFXData.insert(ss.name, NFD_Binary::scansToScan(&(pBinaryInfo->basic_info), &ss));
        }
    }
}

void NFD_Binary::handle_FixDetects(QIODevice *pDevice, XScanEngine::SCAN_OPTIONS *pOptions, NFD_Binary::BINARYINFO_STRUCT *pBinaryInfo)
{
    Q_UNUSED(pDevice)
    Q_UNUSED(pOptions)

    if (pBinaryInfo->basic_info.mapResultFormats.contains(XScanEngine::RECORD_NAME_PDF)) {
        pBinaryInfo->basic_info.mapResultTexts.clear();

        pBinaryInfo->basic_info.mapResultFormats[XScanEngine::RECORD_NAME_PDF].id.fileType = XBinary::FT_BINARY;
        pBinaryInfo->basic_info.id.fileType = XBinary::FT_BINARY;
    }
}

namespace {

XScanEngine::RECORD_NAME resourceName(quint32 id)
{
    switch (id) {
        case XPE_DEF::S_RT_DIALOG: return XScanEngine::RECORD_NAME_RESOURCE_DIALOG;
        case XPE_DEF::S_RT_STRING: return XScanEngine::RECORD_NAME_RESOURCE_STRINGTABLE;
        case XPE_DEF::S_RT_VERSION: return XScanEngine::RECORD_NAME_RESOURCE_VERSIONINFO;
        case XPE_DEF::S_RT_ICON: return XScanEngine::RECORD_NAME_RESOURCE_ICON;
        case XPE_DEF::S_RT_CURSOR: return XScanEngine::RECORD_NAME_RESOURCE_CURSOR;
        case XPE_DEF::S_RT_MENU: return XScanEngine::RECORD_NAME_RESOURCE_MENU;
        default: return XScanEngine::RECORD_NAME_UNKNOWN;
    }
}

void scanHeaders(NFD_Binary::BASIC_INFO &info, const XScanEngine::SCAN_OPTIONS *options, XBinary::PDSTRUCT *progress)
{
    const auto scan = [&](NFD_Binary::SIGNATURE_RECORD *records, qint32 bytes, XBinary::FT fallback, DETECTTYPE type) {
        NFD_Binary::signatureScan(&info.mapHeaderDetects, info.sHeaderSignature, records, bytes, info.id.fileType, fallback, &info, type, progress);
    };

    scan(NFD_Binary::getBinaryRecords(), NFD_Binary::getBinaryRecordsSize(), XBinary::FT_BINARY, DETECTTYPE_HEADER);
    scan(NFD_Binary::getArchiveRecords(), NFD_Binary::getArchiveRecordsSize(), XBinary::FT_ARCHIVE, DETECTTYPE_HEADER);

    switch (info.parentId.filePart) {
        case XBinary::FILEPART_OVERLAY: scan(NFD_Binary::getPEOverlayRecords(), NFD_Binary::getPEOverlayRecordsSize(), XBinary::FT_BINARY, DETECTTYPE_OVERLAY); break;
        case XBinary::FILEPART_DEBUGDATA: scan(NFD_Binary::getDebugdataRecords(), NFD_Binary::getDebugdataRecordsSize(), XBinary::FT_BINARY, DETECTTYPE_DEBUGDATA); break;
        case XBinary::FILEPART_RESOURCE:
            if (info.mapHeaderDetects.isEmpty()) {
                NFD_Binary::SCANS_STRUCT record = {};
                record.fileType = info.id.fileType;
                record.type = XScanEngine::RECORD_TYPE_FORMAT;
                record.name = resourceName(options->varInfo.toUInt());
                if (record.name != XScanEngine::RECORD_NAME_UNKNOWN) {
                    info.mapHeaderDetects.insert(record.name, record);
                }
            }
            break;
        default: break;
    }
}

void readHeaderText(XBinary &binary, NFD_Binary::BINARYINFO_STRUCT &result)
{
    QByteArray sample = binary.read_array(0, qMin<qint64>(result.basic_info.id.nSize, 0x8000));
    result.bIsPlainText = binary.isPlainTextType(&sample);
    sample.truncate(0x2000);
    result.bIsUTF8 = binary.isUTF8TextType(&sample);
    sample.truncate(0x1000);
    result.unicodeType = binary.getUnicodeType(&sample);

    const int size = sample.size();
    const bool utf16Bom = sample.startsWith("\xff\xfe") || sample.startsWith("\xfe\xff");
    if (result.unicodeType != XBinary::UNICODE_TYPE_NONE && !utf16Bom) {
        // Unmarked Latin UTF-16 has a consistent high-byte lane. Binary data
        // with zero padding in both lanes is not sufficient evidence of text.
        int even = 0, odd = 0;
        for (int i = 0; i + 1 < size; i += 2) {
            even += sample.at(i) == 0;
            odd += sample.at(i + 1) == 0;
        }
        if (result.basic_info.id.nSize % 2 || qMin(even, odd) * 4 > qMax(even, odd)) {
            result.unicodeType = XBinary::UNICODE_TYPE_NONE;
        } else {
            result.unicodeType = odd > even ? XBinary::UNICODE_TYPE_LE : XBinary::UNICODE_TYPE_BE;
        }
    }
    if (result.unicodeType != XBinary::UNICODE_TYPE_NONE) {
        result.sHeaderText = binary.read_unicodeString(utf16Bom ? 2 : 0, size, result.unicodeType == XBinary::UNICODE_TYPE_BE);
    } else if (result.bIsUTF8) {
        result.sHeaderText = binary.read_utf8String(sample.startsWith("\xef\xbb\xbf") ? 3 : 0, size);
    } else if (result.bIsPlainText) {
        result.sHeaderText = binary.read_ansiString(0, size);
    } else if (size >= 2 && binary.read_uint8(0) == '#' && binary.read_uint8(1) == '!') {
        result.sHeaderText = binary.read_ansiString(0, qMin<qint64>(result.basic_info.id.nSize, 0x4000));
    }
}

}  // namespace

NFD_Binary::BINARYINFO_STRUCT NFD_Binary::getInfo(QIODevice *pDevice, XBinary::FT fileType, XScanEngine::SCANID parentId, XScanEngine::SCAN_OPTIONS *pOptions,
                                                  qint64 nOffset, XBinary::PDSTRUCT *pPdStruct)
{
    QElapsedTimer timer;
    timer.start();

    BINARYINFO_STRUCT result = {};

    XBinary binary(pDevice, pOptions->bIsImage);
    binary.setFileType(fileType);

    if (binary.isValid(pPdStruct) && XBinary::isPdStructNotCanceled(pPdStruct)) {
        result.basic_info = NFD_Binary::_initBasicInfo(&binary, parentId, pOptions, nOffset, pPdStruct);

        scanHeaders(result.basic_info, pOptions, pPdStruct);
        readHeaderText(binary, result);

        NFD_Binary::handle_Texts(pDevice, pOptions, &result, pPdStruct);
        NFD_Binary::handle_Formats(pDevice, pOptions, &result);
        NFD_Binary::handle_Databases(pDevice, pOptions, &result);
        NFD_Binary::handle_Images(pDevice, pOptions, &result);
        NFD_Binary::handle_Archives(pDevice, pOptions, &result, pPdStruct);
        NFD_Binary::handle_Certificates(pDevice, pOptions, &result);
        NFD_Binary::handle_DebugData(pDevice, pOptions, &result, pPdStruct);
        NFD_Binary::handle_InstallerData(pDevice, pOptions, &result);
        NFD_Binary::handle_SFXData(pDevice, pOptions, &result);
        NFD_Binary::handle_ProtectorData(pDevice, pOptions, &result);
        NFD_Binary::handle_LibraryData(pDevice, pOptions, &result);

        if (result.basic_info.parentId.filePart == XBinary::FILEPART_RESOURCE) {
            NFD_Binary::handle_Resources(pDevice, pOptions, &result);
        }

        NFD_Binary::handle_FixDetects(pDevice, pOptions, &result);

        NFD_Binary::_handleResult(&(result.basic_info), pPdStruct);
    }

    result.basic_info.nElapsedTime = timer.elapsed();

    return result;
}
