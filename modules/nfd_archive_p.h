/* SPDX-License-Identifier: MIT */
#ifndef NFD_ARCHIVE_P_H
#define NFD_ARCHIVE_P_H

#include "nfd_binary.h"
#include <QtEndian>

namespace NFDArchive {

// Probes share the input device with subsequent detectors. Keep their read
// budgets local, but restore the cursor on every return path.
class DevicePosition {
    Q_DISABLE_COPY(DevicePosition)
public:
    explicit DevicePosition(QIODevice *device) : m_device(device), m_position(device && device->isOpen() && !device->isSequential() ? device->pos() : -1)
    {
    }
    ~DevicePosition()
    {
        if (m_position >= 0 && m_device->pos() != m_position) m_device->seek(m_position);
    }

private:
    QIODevice *m_device;
    qint64 m_position;
};

// Callers establish the enclosing header's size before accessing its fields.
inline quint8 u8(const QByteArray &data, int offset)
{
    return static_cast<quint8>(data.at(offset));
}

inline quint16 le16(const QByteArray &data, int offset)
{
    return qFromLittleEndian<quint16>(reinterpret_cast<const uchar *>(data.constData() + offset));
}

inline quint32 le32(const QByteArray &data, int offset)
{
    return qFromLittleEndian<quint32>(reinterpret_cast<const uchar *>(data.constData() + offset));
}

inline quint64 le64(const QByteArray &data, int offset)
{
    return qFromLittleEndian<quint64>(reinterpret_cast<const uchar *>(data.constData() + offset));
}

inline quint16 be16(const QByteArray &data, int offset)
{
    return qFromBigEndian<quint16>(reinterpret_cast<const uchar *>(data.constData() + offset));
}

inline quint32 be32(const QByteArray &data, int offset)
{
    return qFromBigEndian<quint32>(reinterpret_cast<const uchar *>(data.constData() + offset));
}

inline void storeArchive(NFD_Binary::BASIC_INFO &info, NFD_Binary::SCANS_STRUCT record)
{
    // scansToScan snapshots the ID, so classify it before conversion.
    info.id.fileType = XBinary::FT_ARCHIVE;
    info.mapResultArchives.insert(record.name, NFD_Binary::scansToScan(&info, &record));
}

inline bool addArchive(NFD_Binary::BINARYINFO_STRUCT *info, XScanEngine::RECORD_NAME name, const QString &version, const QString &detail,
                       const QString &customName = QString())
{
    auto record = NFD_Binary::getScansStruct(0, XBinary::FT_ARCHIVE, XScanEngine::RECORD_TYPE_FORMAT, name, version, detail, 0);
    record.sName = customName;
    storeArchive(info->basic_info, record);
    return true;
}

}  // namespace NFDArchive

#endif  // NFD_ARCHIVE_P_H
