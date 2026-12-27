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
#include "specabstract.h"
#include "modules/nfd_dotnet.h"
#include <algorithm>

namespace {

// A module owns its format-specific data. Only the common scan state crosses
// the engine boundary, including the parent of nested scans.
struct DetectionRequest {
    QIODevice *device;
    const XScanEngine::SCANID &parentId;
    XScanEngine::SCAN_OPTIONS *options;
    XBinary::PDSTRUCT *progress;

    template <typename Detector>
    NFD_Binary::BASIC_INFO run() const
    {
        return Detector::getInfo(device, parentId, options, 0, progress).basic_info;
    }

    NFD_Binary::BASIC_INFO detect(XBinary::FT fileType) const
    {
        switch (fileType) {
            case XBinary::FT_PE32:
            case XBinary::FT_PE64: return run<NFD_PE>();
            case XBinary::FT_ELF32:
            case XBinary::FT_ELF64: return run<NFD_ELF>();
            case XBinary::FT_MACHO32:
            case XBinary::FT_MACHO64: return run<NFD_MACH>();
            case XBinary::FT_LE: return run<NFD_LE>();
            case XBinary::FT_LX: return run<NFD_LX>();
            case XBinary::FT_NE: return run<NFD_NE>();
            case XBinary::FT_MSDOS: return run<NFD_MSDOS>();
            case XBinary::FT_JAR: return run<NFD_JAR>();
            case XBinary::FT_APK: return run<NFD_APK>();
            case XBinary::FT_ZIP:
            case XBinary::FT_IPA: return run<NFD_ZIP>();
            case XBinary::FT_JAVACLASS: return run<NFD_JavaClass>();
            case XBinary::FT_CLI_ASSEMBLY: return run<NFD_DOTNET>();
            case XBinary::FT_DEX: return run<NFD_DEX>();
            case XBinary::FT_AMIGAHUNK: return run<NFD_Amiga>();
            case XBinary::FT_PDF: return run<NFD_PDF>();
            case XBinary::FT_JPEG: return run<NFD_JPEG>();
            case XBinary::FT_CFBF: return run<NFD_CFBF>();
            case XBinary::FT_COM: return run<NFD_COM>();
            default: return NFD_Binary::getInfo(device, fileType, parentId, options, 0, progress).basic_info;
        }
    }
};

// The PE and its CLI metadata can describe the same tool. Keep the PE result
// with its version details, plus any tools found only in the CLI pass.
void removeParentMatches(QList<XScanEngine::SCANSTRUCT> &records, const XScanEngine::SCANID &parent, const QList<XScanEngine::SCANSTRUCT> &previous)
{
    if (parent.sUuid.isEmpty() || (parent.fileType != XBinary::FT_PE32 && parent.fileType != XBinary::FT_PE64)) return;

    const auto alreadyReported = [&](const XScanEngine::SCANSTRUCT &record) {
        if (record.type != XScanEngine::RECORD_TYPE_NETOBFUSCATOR && record.type != XScanEngine::RECORD_TYPE_NETCOMPRESSOR &&
            !(record.type == XScanEngine::RECORD_TYPE_PACKER && record.name == XScanEngine::RECORD_NAME_NSPACK)) return false;
        for (const auto &candidate : previous) {
            if (candidate.id.sUuid != parent.sUuid || candidate.type != record.type) continue;
            if (candidate.name == record.name) return true;
            // The deep PE scan can refine the shared Confuser metadata marker.
            if (candidate.name == XScanEngine::RECORD_NAME_CONFUSEREX && record.name == XScanEngine::RECORD_NAME_CONFUSER) return true;
        }
        return false;
    };
    records.erase(std::remove_if(records.begin(), records.end(), alreadyReported), records.end());
}

}  // namespace

SpecAbstract::SpecAbstract(QObject *pParent) : XScanEngine(pParent)
{
}

QString SpecAbstract::getEngineName()
{
    return QStringLiteral("nfd");
}

XScanEngine::SCANENGINETYPE SpecAbstract::getEngineType()
{
    return XScanEngine::SCANENGINETYPE_NFD;
}

void SpecAbstract::_processDetect(XScanEngine::SCANID *pScanID, XScanEngine::SCAN_RESULT *pScanResult, QIODevice *pDevice, const XScanEngine::SCANID &parentId,
                                  XBinary::FT fileType, XScanEngine::SCAN_OPTIONS *pScanOptions, bool bAddUnknown, XBinary::PDSTRUCT *pPdStruct)
{
    const DetectionRequest request = {pDevice, parentId, pScanOptions, pPdStruct};
    NFD_Binary::BASIC_INFO info = request.detect(fileType);

    if (bAddUnknown && info.listDetects.isEmpty()) {
        NFD_Binary::SCANS_STRUCT unknown = {};
        unknown.type = RECORD_TYPE_UNKNOWN;
        unknown.name = RECORD_NAME_UNKNOWN;
        unknown.bIsUnknown = true;
        info.listDetects.append(NFD_Binary::scansToScan(&info, &unknown));
    }

    // Only sort this pass. Earlier passes may already have appended records.
    QList<XScanEngine::SCANSTRUCT> records = NFD_Binary::convert(&info.listDetects);
    if (fileType == XBinary::FT_CLI_ASSEMBLY) {
        removeParentMatches(records, parentId, pScanResult->listRecords);
    }
    if (pScanOptions->bIsSort) {
        sortRecords(&records);
    }

    pScanResult->listRecords.append(records);
    pScanResult->listDebugRecords.append(NFD_Binary::convertHeur(&info.listHeurs));
    if (pScanID) {
        *pScanID = info.id;
    }
}
