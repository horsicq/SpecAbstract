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
#include "nfd_archive.h"
#include "nfd_archive_p.h"
#include "nfd_archiveheaders.h"
#include "nfd_compression.h"
#include "nfd_containers.h"
#include "nfd_legacy.h"
#include "nfd_zip.h"
#include "xbzip2.h"

NFD_Archive::NFD_Archive(XArchive *pArchive, XBinary::FILEPART filePart, const OPTIONS &scanOptions, XBinary::PDSTRUCT *pPdStruct)
    : Archive_Script(pArchive, filePart, scanOptions, pPdStruct)
{
}

namespace {

using Info = NFD_Binary::BASIC_INFO;

void scanZip(QIODevice *device, Info &info, XBinary::PDSTRUCT *progress)
{
    XZip zip(device);
    if (zip.isValid(progress)) {
        info.id.fileType = XBinary::FT_ARCHIVE;
        const QList<XArchive::RECORD> records = zip.getRecords(20000, progress);
        NFD_ZIP::handle_Container(&info, &records, progress);
    } else {
        const XBinary::FT originalType = info.id.fileType;
        info.id.fileType = XBinary::FT_ARCHIVE;
        if (!NFD_ZIP::handle_ContainerHeader(device, &info, progress)) {
            info.id.fileType = originalType;
        }
    }
}

template <typename Archive>
void scanDirectory(QIODevice *device, Info &info, XScanEngine::RECORD_NAME name, XBinary::PDSTRUCT *progress)
{
    Archive archive(device);
    if (!archive.isValid(progress)) return;

    auto record = info.mapHeaderDetects.value(name);
    record.sVersion = archive.getVersion();
    record.sInfo = QString("%1 records").arg(archive.getNumberOfRecords(progress));
    NFDArchive::storeArchive(info, record);
}

bool hasLzvnBlock(XBinary &binary, qint64 size)
{
    // A bvxn block carries two little-endian lengths. Its LZVN payload
    // ends in an eight-byte opcode, followed by another block or bvx$.
    const qint64 payload = binary.read_uint32(8);
    if (payload < 8 || payload > size - 16 || binary.read_uint32(4) > payload * 136) return false;
    const qint64 next = 12 + payload;
    if (binary.read_uint8(next - 8) != 0x06) return false;
    const QByteArray marker = binary.read_array(next, 4);
    return marker == "bvx$" || marker == "bvxn" || marker == "bvx-" || marker == "bvx1" || marker == "bvx2";
}

void scanArchiveHeader(QIODevice *device, XBinary &binary, Info &info, XBinary::PDSTRUCT *progress)
{
    if (!XBinary::isPdStructNotCanceled(progress)) return;
    const NFDArchive::DevicePosition position(device);
    // The first eligible header owns the decision, even when validation fails.
    const auto has = [&](XScanEngine::RECORD_NAME name, qint64 minimum) { return info.mapHeaderDetects.contains(name) && info.id.nSize >= minimum; };
    const auto store = [&](XScanEngine::RECORD_NAME name) { NFDArchive::storeArchive(info, info.mapHeaderDetects.value(name)); };

    if (has(XScanEngine::RECORD_NAME_ZIP, 22)) {
        scanZip(device, info, progress);
    } else if (has(XScanEngine::RECORD_NAME_GZIP, 9)) {
        store(XScanEngine::RECORD_NAME_GZIP);
    } else if (has(XScanEngine::RECORD_NAME_XAR, 9)) {
        store(XScanEngine::RECORD_NAME_XAR);
    } else if (has(XScanEngine::RECORD_NAME_LZFSE, 24)) {
        if (hasLzvnBlock(binary, info.id.nSize)) store(XScanEngine::RECORD_NAME_LZFSE);
    } else if (has(XScanEngine::RECORD_NAME_CAB, 30)) {
        scanDirectory<XCab>(device, info, XScanEngine::RECORD_NAME_CAB, progress);
    } else if (has(XScanEngine::RECORD_NAME_MACHOFAT, 30)) {
        scanDirectory<XMACHOFat>(device, info, XScanEngine::RECORD_NAME_MACHOFAT, progress);
    } else if (info.mapHeaderDetects.contains(XScanEngine::RECORD_NAME_RAR) && binary.read_array(0, 4) == "RE~^" && info.id.nSize >= 7) {
        scanDirectory<XRar>(device, info, XScanEngine::RECORD_NAME_RAR, progress);
    } else if (has(XScanEngine::RECORD_NAME_XZ, 32)) {
        store(XScanEngine::RECORD_NAME_XZ);
    } else if (has(XScanEngine::RECORD_NAME_BZIP2, 14)) {
        const quint8 level = binary.read_uint8(3);
        if (level >= '1' && level <= '9' && XBZIP2::isValid(device, progress)) store(XScanEngine::RECORD_NAME_BZIP2);
    }
}

}  // namespace

void NFD_Binary::handle_Archives(QIODevice *pDevice, XScanEngine::SCAN_OPTIONS *pOptions, NFD_Binary::BINARYINFO_STRUCT *pBinaryInfo, XBinary::PDSTRUCT *pPdStruct)
{
    XBinary binary(pDevice, pOptions->bIsImage);
    BASIC_INFO &info = pBinaryInfo->basic_info;

    // Check outer containers first. A DMG data fork can itself start with zlib.
    if (NFDContainers::detect(pDevice, pBinaryInfo, pPdStruct) || NFDLegacy::detect(pDevice, pBinaryInfo, pPdStruct) ||
        NFDArchiveHeaders::detect(pDevice, pBinaryInfo, pPdStruct) || NFDCompression::detect(pDevice, pBinaryInfo, pPdStruct)) {
        // Prefer structured results over earlier header guesses.
        for (auto it = info.mapResultArchives.constBegin(); it != info.mapResultArchives.constEnd(); ++it) {
            if (it.key() != XScanEngine::RECORD_NAME_UNKNOWN) info.mapResultFormats.remove(it.key());
        }
    } else {
        scanArchiveHeader(pDevice, binary, info, pPdStruct);
        if (info.mapResultArchives.isEmpty()) return;
    }

    info.mapResultFormats.remove(XScanEngine::RECORD_NAME_PLAIN);
    info.mapResultTexts.clear();
}
