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
#include "nfd_pe.h"

NFD_PE::NFD_PE(XPE *pPE, XBinary::FILEPART filePart, const OPTIONS &scanOptions, XBinary::PDSTRUCT *pPdStruct) : PE_Script(pPE, filePart, scanOptions, pPdStruct)
{
}

namespace {

void readHeadersAndDirectories(XPE &pe, NFD_PE::PEINFO_STRUCT &result, XBinary::PDSTRUCT *pPdStruct)
{
    result.bIs64 = pe.is64();

    result.nEntryPointOffset = pe.getEntryPointOffset(&(result.basic_info.memoryMap));
    result.sEntryPointSignature = pe.getSignature(result.nEntryPointOffset, 150);

    result.dosHeader = pe.getDosHeaderEx();
    result.fileHeader = pe.getFileHeader();
    result.nOverlayOffset = pe.getOverlayOffset(pPdStruct);
    result.nOverlaySize = pe.getOverlaySize(pPdStruct);

    if (result.nOverlaySize) {
        result.sOverlaySignature = pe.getSignature(result.nOverlayOffset, 150);
    }

    if (result.bIs64) {
        result.optional_header.optionalHeader64 = pe.getOptionalHeader64();
    } else {
        result.optional_header.optionalHeader32 = pe.getOptionalHeader32();
    }

    result.listSectionHeaders = pe.getSectionHeaders(pPdStruct);
    result.listSectionRecords = pe.getSectionRecords(&result.listSectionHeaders, pPdStruct);
    result.listSectionNames = XPE::getSectionNames(&(result.listSectionRecords), pPdStruct);

    result.listImports = pe.getImports(&(result.basic_info.memoryMap));
    result.listImportRecords = pe.getImportRecords(&(result.basic_info.memoryMap));
    result.nImportHash64 = pe.getImportHash64(&(result.listImportRecords), pPdStruct);
    result.nImportHash32 = pe.getImportHash32(&(result.listImportRecords), pPdStruct);
    result.listImportPositionHashes = pe.getImportPositionHashes(&(result.listImports));

#ifdef QT_DEBUG
    QString sDebugString = QString::number(result.nImportHash64, 16) + " " + QString::number(result.nImportHash32, 16);
    qDebug("Import hash: %s", sDebugString.toLatin1().data());

    QList<XPE::IMPORT_RECORD> listImports = pe.getImportRecords(&(result.basic_info.memoryMap));

    qint32 _nNumberOfImports = listImports.count();

    for (qint32 i = 0; (i < _nNumberOfImports) && (XBinary::isPdStructNotCanceled(pPdStruct)); i++) {
        QString sRecord = listImports.at(i).sLibrary + " " + listImports.at(i).sFunction;

        qDebug("%s", sRecord.toLatin1().data());
    }

    qDebug("=====================================================================");

    QList<quint32> listImportPositionHashesOld = pe.getImportPositionHashes(&(result.listImports), true);

    QList<XPE::IMPORT_HEADER> listImportHeaders = pe.getImports(&(result.basic_info.memoryMap));

    for (qint32 i = 0; (i < listImportHeaders.count()) && (XBinary::isPdStructNotCanceled(pPdStruct)); i++) {
        qDebug("Import hash: %x", result.listImportPositionHashes.at(i));
        qDebug("Import hash(OLD): %x", listImportPositionHashesOld.at(i));
        for (qint32 j = 0; (j < listImportHeaders.at(i).listPositions.count()) && (XBinary::isPdStructNotCanceled(pPdStruct)); j++) {
            qDebug("%s %s", listImportHeaders.at(i).sName.toLatin1().data(), listImportHeaders.at(i).listPositions.at(j).sFunction.toLatin1().data());
        }
    }
#endif
    result.exportHeader = pe.getExport(&(result.basic_info.memoryMap), false, pPdStruct);
    result.listExportFunctionNames = pe.getExportFunctionsList(&(result.exportHeader), pPdStruct);
    result.listResources = pe.getResources(&(result.basic_info.memoryMap), 10000, pPdStruct);
    result.listRichSignatures = pe.getRichSignatureRecords(pPdStruct);
}

void collectSectionInfo(XPE &pe, NFD_PE::PEINFO_STRUCT &result)
{
    result.nEntryPointAddress =
        result.bIs64 ? result.optional_header.optionalHeader64.AddressOfEntryPoint : result.optional_header.optionalHeader32.AddressOfEntryPoint;
    result.nImageBaseAddress = result.bIs64 ? result.optional_header.optionalHeader64.ImageBase : result.optional_header.optionalHeader32.ImageBase;
    result.nMinorLinkerVersion =
        result.bIs64 ? result.optional_header.optionalHeader64.MinorLinkerVersion : result.optional_header.optionalHeader32.MinorLinkerVersion;
    result.nMajorLinkerVersion =
        result.bIs64 ? result.optional_header.optionalHeader64.MajorLinkerVersion : result.optional_header.optionalHeader32.MajorLinkerVersion;
    result.nMinorImageVersion = result.bIs64 ? result.optional_header.optionalHeader64.MinorImageVersion : result.optional_header.optionalHeader32.MinorImageVersion;
    result.nMajorImageVersion = result.bIs64 ? result.optional_header.optionalHeader64.MajorImageVersion : result.optional_header.optionalHeader32.MajorImageVersion;

    result.nEntryPointSection = pe.getEntryPointSection(&(result.basic_info.memoryMap));
    result.nResourcesSection = pe.getImageDirectoryEntrySection(&(result.basic_info.memoryMap), XPE_DEF::S_IMAGE_DIRECTORY_ENTRY_RESOURCE);
    result.nImportSection = pe.getImageDirectoryEntrySection(&(result.basic_info.memoryMap), XPE_DEF::S_IMAGE_DIRECTORY_ENTRY_IMPORT);
    result.nCodeSection = pe.getNormalCodeSection(&(result.basic_info.memoryMap));
    result.nDataSection = pe.getNormalDataSection(&(result.basic_info.memoryMap));
    result.nConstDataSection = pe.getConstDataSection(&(result.basic_info.memoryMap));
    result.nRelocsSection = pe.getImageDirectoryEntrySection(&(result.basic_info.memoryMap), XPE_DEF::S_IMAGE_DIRECTORY_ENTRY_BASERELOC);
    result.nTLSSection = pe.getImageDirectoryEntrySection(&(result.basic_info.memoryMap), XPE_DEF::S_IMAGE_DIRECTORY_ENTRY_TLS);
    result.nIATSection = pe.getImageDirectoryEntrySection(&(result.basic_info.memoryMap), XPE_DEF::S_IMAGE_DIRECTORY_ENTRY_IAT);

    result.bIsNetPresent = ((result.cliInfo.bValid) || (pe.isNETPresent() && (result.basic_info.scanOptions.bIsDeepScan)));
    result.bIsTLSPresent = (result.nTLSSection != -1);

    if (result.nEntryPointSection != -1) {
        result.sEntryPointSectionName = result.listSectionRecords.at(result.nEntryPointSection).sName;
    }

    result.osHeader.nOffset = 0;
    result.osHeader.nSize = qMin(result.basic_info.id.nSize, (qint64)2048);

    const auto sectionRange = [&](qint32 index, XBinary::OFFSETSIZE &range) {
        if (index == -1) return;
        const auto &section = result.listSectionRecords.at(index);
        range.nOffset = section.nOffset;
        range.nSize = section.nSize;
    };
    sectionRange(result.nCodeSection, result.osCodeSection);
    sectionRange(result.nDataSection, result.osDataSection);
    sectionRange(result.nConstDataSection, result.osConstDataSection);
    sectionRange(result.nEntryPointSection, result.osEntryPointSection);
    sectionRange(result.nImportSection, result.osImportSection);
    sectionRange(result.nResourcesSection, result.osResourcesSection);
}

bool scanSignatures(XPE &pe, NFD_PE::PEINFO_STRUCT &result, XBinary::PDSTRUCT *pPdStruct)
{
    NFD_Binary::signatureScan(&result.basic_info.mapHeaderDetects, result.basic_info.sHeaderSignature, NFD_MSDOS::getHeaderLinkerRecords(),
                              NFD_MSDOS::getHeaderLinkerRecordsSize(), result.basic_info.id.fileType, XBinary::FT_MSDOS, &(result.basic_info), DETECTTYPE_HEADER,
                              pPdStruct);
    NFD_Binary::signatureScan(&result.basic_info.mapHeaderDetects, result.basic_info.sHeaderSignature, NFD_PE::getHeaderRecords(), NFD_PE::getHeaderRecordsSize(),
                              result.basic_info.id.fileType, XBinary::FT_PE, &(result.basic_info), DETECTTYPE_HEADER, pPdStruct);
    NFD_Binary::signatureScan(&result.basic_info.mapEntryPointDetects, result.sEntryPointSignature, NFD_PE::getEntrypointRecords(),
                              NFD_PE::getEntrypointRecordsSize(), result.basic_info.id.fileType, XBinary::FT_PE, &(result.basic_info), DETECTTYPE_ENTRYPOINT,
                              pPdStruct);
    NFD_Binary::signatureExpScan(&pe, &(result.basic_info.memoryMap), &result.basic_info.mapEntryPointDetects, result.nEntryPointOffset,
                                 NFD_PE::getEntrypointExpRecords(), NFD_PE::getEntrypointExpRecordsSize(), result.basic_info.id.fileType, XBinary::FT_PE,
                                 &(result.basic_info), DETECTTYPE_ENTRYPOINT, pPdStruct);
    NFD_Binary::signatureScan(&result.basic_info.mapOverlayDetects, result.sOverlaySignature, NFD_Binary::getBinaryRecords(), NFD_Binary::getBinaryRecordsSize(),
                              result.basic_info.id.fileType, XBinary::FT_BINARY, &(result.basic_info), DETECTTYPE_OVERLAY, pPdStruct);
    NFD_Binary::signatureScan(&result.basic_info.mapOverlayDetects, result.sOverlaySignature, NFD_Binary::getArchiveRecords(), NFD_Binary::getArchiveRecordsSize(),
                              result.basic_info.id.fileType, XBinary::FT_ARCHIVE, &(result.basic_info), DETECTTYPE_OVERLAY, pPdStruct);
    NFD_Binary::signatureScan(&result.basic_info.mapOverlayDetects, result.sOverlaySignature, NFD_Binary::getPEOverlayRecords(),
                              NFD_Binary::getPEOverlayRecordsSize(), result.basic_info.id.fileType, XBinary::FT_BINARY, &(result.basic_info), DETECTTYPE_OVERLAY,
                              pPdStruct);

    const auto lifetime = XBinary::retainPdStructLifetime(pPdStruct);
    NFD_Binary::stringScan(&result.basic_info.mapSectionNamesDetects, &result.listSectionNames, NFD_PE::getSectionNamesRecords(),
                           NFD_PE::getSectionNamesRecordsSize(), result.basic_info.id.fileType, XBinary::FT_PE, &(result.basic_info), DETECTTYPE_SECTIONNAME,
                           pPdStruct);
    if (pPdStruct && !XBinary::isPdStructLifetimeAlive(lifetime)) return false;

    NFD_Binary::constScan(&(result.basic_info.mapImportDetects), result.nImportHash64, result.nImportHash32, NFD_PE::getImportHashRecords(),
                          NFD_PE::getImportHashRecordsSize(), result.basic_info.id.fileType, XBinary::FT_PE, &(result.basic_info), DETECTTYPE_IMPORTHASH, pPdStruct);

    NFD_Binary::constScan(&(result.basic_info.mapImportDetects), result.nImportHash64, result.nImportHash32, NFD_PE::getImportHashArmadilloRecords(),
                          NFD_PE::getImportHashArmadilloRecordsSize(), result.basic_info.id.fileType, XBinary::FT_PE, &(result.basic_info), DETECTTYPE_IMPORTHASH,
                          pPdStruct);

    qint32 nNumberOfImports = result.listImportPositionHashes.count();

    for (qint32 i = 0; (i < nNumberOfImports) && (XBinary::isPdStructNotCanceled(pPdStruct)); i++) {
        NFD_Binary::constScan(&(result.basic_info.mapImportDetects), i, result.listImportPositionHashes.at(i), NFD_PE::getImportPositionHashRecords(),
                              NFD_PE::getImportPositionHashRecordsSize(), result.basic_info.id.fileType, XBinary::FT_PE, &(result.basic_info), DETECTTYPE_IMPORTHASH,
                              pPdStruct);
    }

    NFD_Binary::PE_resourcesScan(&(result.basic_info.mapResourcesDetects), &(result.listResources), NFD_PE::getResourcesRecords(), NFD_PE::getResourcesRecordsSize(),
                                 result.basic_info.id.fileType, XBinary::FT_PE, &(result.basic_info), DETECTTYPE_RESOURCES, pPdStruct);
    return true;
}

bool scanStringsAndSections(XPE &pe, QIODevice *pDevice, XScanEngine::SCAN_OPTIONS *pOptions, NFD_PE::PEINFO_STRUCT &result, XBinary::PDSTRUCT *pPdStruct)
{
    if (result.bIsNetPresent) {
        const auto lifetime = XBinary::retainPdStructLifetime(pPdStruct);
        NFD_Binary::stringScan(&result.basic_info.mapDotAnsiStringsDetects, &result.listAnsiStrings, NFD_PE::getDotAnsiStringsRecords(),
                               NFD_PE::getDotAnsiStringsRecordsSize(), result.basic_info.id.fileType, XBinary::FT_PE, &(result.basic_info), DETECTTYPE_NETANSISTRING,
                               pPdStruct);
        if (pPdStruct && !XBinary::isPdStructLifetimeAlive(lifetime)) return false;
        NFD_Binary::stringScan(&result.basic_info.mapDotUnicodeStringsDetects, &result.listUnicodeStrings, NFD_PE::getDotUnicodeStringsRecords(),
                               NFD_PE::getDotUnicodeStringsRecordsSize(), result.basic_info.id.fileType, XBinary::FT_PE, &(result.basic_info),
                               DETECTTYPE_NETUNICODESTRING, pPdStruct);
        if (pPdStruct && !XBinary::isPdStructLifetimeAlive(lifetime)) return false;

        if (result.basic_info.scanOptions.bIsDeepScan) {
            if (pe.checkOffsetSize(result.osCodeSection)) {
                qint64 nSectionOffset = result.osCodeSection.nOffset;
                qint64 nSectionSize = result.osCodeSection.nSize;

                NFD_Binary::memoryScan(&result.basic_info.mapCodeSectionDetects, pDevice, pOptions, nSectionOffset, nSectionSize, NFD_PE::getDotCodeSectionRecords(),
                                       NFD_PE::getDotCodeSectionRecordsSize(), result.basic_info.id.fileType, XBinary::FT_PE, &(result.basic_info),
                                       DETECTTYPE_CODESECTION, pPdStruct);
            }
        }
    }

    if (result.basic_info.scanOptions.bIsDeepScan) {
        if (pe.checkOffsetSize(result.osCodeSection)) {
            qint64 nSectionOffset = result.osCodeSection.nOffset;
            qint64 nSectionSize = result.osCodeSection.nSize;

            NFD_Binary::memoryScan(&result.basic_info.mapCodeSectionDetects, pDevice, pOptions, nSectionOffset, nSectionSize, NFD_PE::getCodeSectionRecords(),
                                   NFD_PE::getCodeSectionRecordsSize(), result.basic_info.id.fileType, XBinary::FT_PE, &(result.basic_info), DETECTTYPE_CODESECTION,
                                   pPdStruct);
        }

        if (pe.checkOffsetSize(result.osEntryPointSection)) {
            qint64 nSectionOffset = result.osEntryPointSection.nOffset;
            qint64 nSectionSize = result.osEntryPointSection.nSize;

            NFD_Binary::memoryScan(&result.basic_info.mapEntryPointSectionDetects, pDevice, pOptions, nSectionOffset, nSectionSize,
                                   NFD_PE::getEntrypointSectionRecords(), NFD_PE::getEntrypointSectionRecordsSize(), result.basic_info.id.fileType, XBinary::FT_PE,
                                   &(result.basic_info), DETECTTYPE_ENTRYPOINTSECTION, pPdStruct);
        }
    }
    return true;
}

// Handlers share detection maps. Preserve their order so later checks can refine earlier matches.
void runHandlers(QIODevice *pDevice, XScanEngine::SCAN_OPTIONS *pOptions, NFD_PE::PEINFO_STRUCT &result, XBinary::PDSTRUCT *pPdStruct)
{
    NFD_PE::handle_import(pDevice, pOptions, &result, pPdStruct);

    NFD_PE::handle_OperationSystem(pDevice, pOptions, &result, pPdStruct);
    NFD_PE::handle_Protection(pDevice, pOptions, &result, pPdStruct);
    NFD_PE::handle_SafeengineShielden(pDevice, pOptions, &result, pPdStruct);
    NFD_PE::handle_VProtect(pDevice, pOptions, &result, pPdStruct);
    NFD_PE::handle_TTProtect(pDevice, pOptions, &result, pPdStruct);  // TODO remove
    NFD_PE::handle_VMProtect(pDevice, pOptions, &result, pPdStruct);
    NFD_PE::handle_tElock(pDevice, pOptions, &result, pPdStruct);
    NFD_PE::handle_Armadillo(pDevice, pOptions, &result, pPdStruct);
    NFD_PE::handle_Obsidium(pDevice, pOptions, &result, pPdStruct);
    NFD_PE::handle_Themida(pDevice, pOptions, &result, pPdStruct);
    NFD_PE::handle_StarForce(pDevice, pOptions, &result, pPdStruct);
    NFD_PE::handle_Petite(pDevice, pOptions, &result, pPdStruct);
    NFD_PE::handle_NETProtection(pDevice, pOptions, &result, pPdStruct);
    NFD_PE::handle_PolyMorph(pDevice, pOptions, &result, pPdStruct);
    NFD_PE::handle_Microsoft(pDevice, pOptions, &result, pPdStruct);
    NFD_PE::handle_Borland(pDevice, pOptions, &result, pPdStruct);
    NFD_PE::handle_Watcom(pDevice, pOptions, &result, pPdStruct);
    NFD_PE::handle_Tools(pDevice, pOptions, &result, pPdStruct);
    NFD_PE::handle_wxWidgets(pDevice, pOptions, &result, pPdStruct);
    NFD_PE::handle_GCC(pDevice, pOptions, &result, pPdStruct);
    NFD_PE::handle_Signtools(pDevice, pOptions, &result, pPdStruct);
    NFD_PE::handle_SFX(pDevice, pOptions, &result, pPdStruct);
    NFD_PE::handle_Installers(pDevice, pOptions, &result, pPdStruct);
    NFD_PE::handle_DongleProtection(pDevice, pOptions, &result, pPdStruct);
    NFD_PE::handle_NeoLite(pDevice, pOptions, &result, pPdStruct);
    NFD_PE::handle_PrivateEXEProtector(pDevice, pOptions, &result, pPdStruct);

    NFD_PE::handle_VisualBasicCryptors(pDevice, pOptions, &result, pPdStruct);
    NFD_PE::handle_DelphiCryptors(pDevice, pOptions, &result, pPdStruct);

    NFD_PE::handle_Joiners(pDevice, pOptions, &result, pPdStruct);
    NFD_PE::handle_PETools(pDevice, pOptions, &result, pPdStruct);

    NFD_PE::handle_DebugData(pDevice, pOptions, &result, pPdStruct);

    if (pOptions->bIsHeuristicScan) {
        NFD_PE::handle_UnknownProtection(pDevice, pOptions, &result, pPdStruct);
    }

    NFD_PE::handle_FixDetects(pDevice, pOptions, &result, pPdStruct);
}

}  // namespace

void NFD_PE::handle_FixDetects(QIODevice *pDevice, XScanEngine::SCAN_OPTIONS *pOptions, NFD_PE::PEINFO_STRUCT *pPEInfo, XBinary::PDSTRUCT *pPdStruct)
{
    Q_UNUSED(pDevice)
    Q_UNUSED(pOptions)
    Q_UNUSED(pPdStruct)

    if (pPEInfo->basic_info.mapResultPackers.contains(XScanEngine::RECORD_NAME_RLPACK) ||
        pPEInfo->basic_info.mapResultPackers.contains(XScanEngine::RECORD_NAME_BACKDOORPECOMPRESSPROTECTOR)) {
        pPEInfo->basic_info.mapResultLinkers.remove(XScanEngine::RECORD_NAME_MICROSOFTLINKER);
        pPEInfo->basic_info.mapResultCompilers.remove(XScanEngine::RECORD_NAME_MASM);
        pPEInfo->basic_info.mapResultTools.remove(XScanEngine::RECORD_NAME_MASM32);
    }

    if (pPEInfo->basic_info.mapResultPackers.contains(XScanEngine::RECORD_NAME_AHPACKER) ||
        pPEInfo->basic_info.mapResultPackers.contains(XScanEngine::RECORD_NAME_EPEXEPACK)) {
        pPEInfo->basic_info.mapResultPackers.remove(XScanEngine::RECORD_NAME_AHPACKER);
    }

    // Check SafeEngine
    if (pPEInfo->basic_info.mapResultCompilers.contains(XScanEngine::RECORD_NAME_VISUALCCPP) &&
        pPEInfo->basic_info.mapResultCompilers.contains(XScanEngine::RECORD_NAME_BORLANDOBJECTPASCALDELPHI)) {
        pPEInfo->basic_info.mapResultCompilers.remove(XScanEngine::RECORD_NAME_BORLANDOBJECTPASCALDELPHI);
    }

    if (pPEInfo->basic_info.mapResultLinkers.contains(XScanEngine::RECORD_NAME_MICROSOFTLINKER) &&
        pPEInfo->basic_info.mapResultLinkers.contains(XScanEngine::RECORD_NAME_TURBOLINKER)) {
        pPEInfo->basic_info.mapResultLinkers.remove(XScanEngine::RECORD_NAME_TURBOLINKER);
    }

    if (pPEInfo->basic_info.mapResultTools.contains(XScanEngine::RECORD_NAME_MICROSOFTVISUALSTUDIO) &&
        pPEInfo->basic_info.mapResultTools.contains(XScanEngine::RECORD_NAME_BORLANDDELPHI)) {
        pPEInfo->basic_info.mapResultTools.remove(XScanEngine::RECORD_NAME_BORLANDDELPHI);
    }

    if (pPEInfo->basic_info.mapResultPackers.contains(XScanEngine::RECORD_NAME_SIMPLEPACK) &&
        pPEInfo->basic_info.mapResultCompilers.contains(XScanEngine::RECORD_NAME_FASM)) {
        pPEInfo->basic_info.mapResultCompilers.remove(XScanEngine::RECORD_NAME_FASM);
    }
}

NFD_PE::PEINFO_STRUCT NFD_PE::getInfo(QIODevice *pDevice, XScanEngine::SCANID parentId, XScanEngine::SCAN_OPTIONS *pOptions, qint64 nOffset, XBinary::PDSTRUCT *pPdStruct)
{
    QElapsedTimer timer;
    timer.start();

    PEINFO_STRUCT result = {};

    XPE pe(pDevice, pOptions->bIsImage);

    if (pe.isValid(pPdStruct) && XBinary::isPdStructNotCanceled(pPdStruct)) {
        result.basic_info = NFD_Binary::_initBasicInfo(&pe, parentId, pOptions, nOffset, pPdStruct);
        readHeadersAndDirectories(pe, result, pPdStruct);

        XCLIAssembly cliAssembly(pDevice, pOptions->bIsImage);
        result.cliInfo = cliAssembly.getCliInfo(true, pPdStruct);
        result.listAnsiStrings = cliAssembly.getAnsiStrings(&(result.cliInfo), pPdStruct);
        result.listUnicodeStrings = cliAssembly.getUnicodeStrings(&(result.cliInfo), pPdStruct);
        result.sResourceManifest = pe.getResourceManifest(&result.listResources);
        result.resVersion = pe.getResourcesVersion(&result.listResources, pPdStruct);

        collectSectionInfo(pe, result);
        if (!scanSignatures(pe, result, pPdStruct)) return result;
        NFD_PE::x86Emul(pDevice, pOptions, &result, pPdStruct);
        if (!scanStringsAndSections(pe, pDevice, pOptions, result, pPdStruct)) return result;
        runHandlers(pDevice, pOptions, result, pPdStruct);

        NFD_Binary::_handleResult(&(result.basic_info), pPdStruct);
    }

    result.basic_info.nElapsedTime = timer.elapsed();

    return result;
}
