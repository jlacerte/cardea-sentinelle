/*
 * Nextcloud Sentinel Edition - Realistic sandbox shared by the Kill Switch scenario tests
 *
 * SPDX-FileCopyrightText: 2026 Nextcloud Sentinel Project
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#pragma once

#include <QByteArray>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QRandomGenerator>
#include <QRegularExpression>
#include <QString>
#include <QStringList>
#include <QTemporaryDir>
#include <QVector>

#include "libsync/killswitch/detectors/formatsignaturedetector.h"

namespace KillSwitchTestUtils {

using OCC::FormatSignatureDetector;

constexpr int KB = 1024;
constexpr int MB = 1024 * KB;

// ---------- byte helpers ----------

inline QByteArray randomBytes(int size)
{
    QByteArray data(size, Qt::Uninitialized);
    const int words = size / 4;
    if (words > 0) {
        QRandomGenerator::global()->fillRange(reinterpret_cast<quint32 *>(data.data()), words);
    }
    for (int i = words * 4; i < size; ++i) {
        data[i] = static_cast<char>(QRandomGenerator::global()->bounded(256));
    }
    return data;
}

inline QByteArray u32be(quint32 v)
{
    QByteArray out;
    out.append(static_cast<char>(v >> 24));
    out.append(static_cast<char>(v >> 16));
    out.append(static_cast<char>(v >> 8));
    out.append(static_cast<char>(v));
    return out;
}

inline QByteArray u16le(quint16 v)
{
    QByteArray out;
    out.append(static_cast<char>(v));
    out.append(static_cast<char>(v >> 8));
    return out;
}

inline QByteArray u32le(quint32 v)
{
    return u16le(static_cast<quint16>(v)) + u16le(static_cast<quint16>(v >> 16));
}

struct ZipEntry {
    QByteArray name;
    QByteArray content;
};

inline QByteArray zipLocalHeader(const ZipEntry &entry)
{
    QByteArray local = QByteArray::fromHex("504B0304");
    local += u16le(20) + u16le(0) + u16le(0) + u16le(0) + u16le(0);     // version, flags, stored, time, date
    local += u32le(FormatSignatureDetector::crc32(entry.content));
    local += u32le(static_cast<quint32>(entry.content.size()));
    local += u32le(static_cast<quint32>(entry.content.size()));
    local += u16le(static_cast<quint16>(entry.name.size())) + u16le(0);
    return local + entry.name;
}

inline QByteArray zipCentralHeader(const ZipEntry &entry, quint32 localOffset)
{
    QByteArray central = QByteArray::fromHex("504B0102");
    central += u16le(20) + u16le(20) + u16le(0) + u16le(0) + u16le(0) + u16le(0);
    central += u32le(FormatSignatureDetector::crc32(entry.content));
    central += u32le(static_cast<quint32>(entry.content.size()));
    central += u32le(static_cast<quint32>(entry.content.size()));
    central += u16le(static_cast<quint16>(entry.name.size())) + u16le(0) + u16le(0);
    central += u16le(0) + u16le(0) + u32le(0);
    central += u32le(localOffset);
    return central + entry.name;
}

/// A proper ZIP archive: local headers + data, central directory, EOCD
inline QByteArray zipArchive(const QVector<ZipEntry> &entries)
{
    QByteArray data;
    QByteArray central;
    for (const ZipEntry &entry : entries) {
        central += zipCentralHeader(entry, static_cast<quint32>(data.size()));
        data += zipLocalHeader(entry) + entry.content;
    }
    QByteArray eocd = QByteArray::fromHex("504B0506");
    eocd += u16le(0) + u16le(0);
    eocd += u16le(static_cast<quint16>(entries.size())) + u16le(static_cast<quint16>(entries.size()));
    eocd += u32le(static_cast<quint32>(central.size())) + u32le(static_cast<quint32>(data.size())) + u16le(0);
    return data + central + eocd;
}

// Office documents are ZIP containers: the XML parts plus (deflated-looking)
// random media entries of at most 128 KB each, like the images of a real file
inline QByteArray officeDocument(int payloadSize)
{
    QVector<ZipEntry> entries;
    entries.append({"[Content_Types].xml", QByteArray("<?xml version=\"1.0\" encoding=\"UTF-8\"?><Types/>")});
    const int documentSize = qMin(payloadSize, 32 * KB);
    entries.append({"word/document.xml", randomBytes(documentSize)});
    int remaining = payloadSize - documentSize;
    for (int image = 1; remaining > 0; ++image) {
        const int size = qMin(remaining, 128 * KB);
        entries.append({"word/media/image" + QByteArray::number(image) + ".jpeg", randomBytes(size)});
        remaining -= size;
    }
    return zipArchive(entries);
}

// A PDF with a classic cross-reference table: the content is split into
// stream objects of at most 128 KB (one image per page, like a scan)
inline QByteArray pdfDocument(int streamSize)
{
    QByteArray pdf("%PDF-1.7\n%\xE2\xE3\xCF\xD3\n");
    QVector<int> offsets;
    auto addObject = [&pdf, &offsets](const QByteArray &body) {
        offsets.append(pdf.size());
        pdf += QByteArray::number(offsets.size()) + " 0 obj\n" + body + "\nendobj\n";
    };
    const int pages = qMax(1, (streamSize + 128 * KB - 1) / (128 * KB));
    addObject("<< /Type /Catalog /Pages 2 0 R >>");
    QByteArray kids;
    for (int i = 0; i < pages; ++i) {
        kids += QByteArray::number(3 + i) + " 0 R ";
    }
    addObject("<< /Type /Pages /Kids [" + kids + "] /Count " + QByteArray::number(pages) + " >>");
    int remaining = streamSize;
    for (int i = 0; i < pages; ++i) {
        const int size = qMin(remaining, 128 * KB);
        remaining -= size;
        addObject("<< /Type /Page /Parent 2 0 R /Length " + QByteArray::number(size) + " /Filter /FlateDecode >>\nstream\n"
                  + randomBytes(size) + "\nendstream");
    }
    const int xrefOffset = pdf.size();
    pdf += "xref\n0 " + QByteArray::number(offsets.size() + 1) + "\n0000000000 65535 f \n";
    for (int offset : offsets) {
        pdf += QByteArray::number(offset).rightJustified(10, '0') + " 00000 n \n";
    }
    pdf += "trailer\n<< /Size " + QByteArray::number(offsets.size() + 1) + " /Root 1 0 R >>\n"
           "startxref\n" + QByteArray::number(xrefOffset) + "\n%%EOF\n";
    return pdf;
}

inline QByteArray pngChunk(const QByteArray &type, const QByteArray &data)
{
    return u32be(static_cast<quint32>(data.size())) + type + data
        + u32be(FormatSignatureDetector::crc32(type + data));
}

inline QByteArray pngImage(int idatSize)
{
    QByteArray ihdr = u32be(640) + u32be(480);
    ihdr.append('\x08'); // bit depth
    ihdr.append('\x02'); // truecolor
    ihdr.append('\0');
    ihdr.append('\0');
    ihdr.append('\0');
    return QByteArray::fromHex("89504E470D0A1A0A")
        + pngChunk("IHDR", ihdr)
        + pngChunk("IDAT", randomBytes(idatSize))
        + pngChunk("IEND", QByteArray());
}

// Entropy-coded data as a real encoder writes it: every FF is stuffed with a
// 00 and a restart marker follows every 8 KB
inline QByteArray jpegScanData(int size)
{
    QByteArray scan = randomBytes(size);
    for (int i = 0; i < scan.size(); ++i) {
        if (static_cast<quint8>(scan.at(i)) == 0xFF) {
            if (i + 1 < scan.size()) {
                scan[i + 1] = '\0';
            }
            ++i;
        }
    }
    for (int i = 8 * KB; i + 1 < scan.size(); i += 8 * KB) {
        scan[i] = '\xFF';
        scan[i + 1] = static_cast<char>(0xD0 + (i / (8 * KB)) % 8);
    }
    if (!scan.isEmpty() && static_cast<quint8>(scan.at(scan.size() - 1)) == 0xFF) {
        scan[scan.size() - 1] = '\x7F';
    }
    return scan;
}

inline QByteArray jpegImage(int scanBytes)
{
    QByteArray jpeg = QByteArray::fromHex("FFD8");
    // APP0 / JFIF, length 16
    jpeg += QByteArray::fromHex("FFE0" "0010" "4A46494600" "0101" "00" "0001" "0001" "0000");
    // DQT, length 67
    jpeg += QByteArray::fromHex("FFDB" "0043" "00") + QByteArray(64, '\x10');
    // SOF0, length 11: 8 bit, 1x1, one component
    jpeg += QByteArray::fromHex("FFC0" "000B" "08" "0001" "0001" "01" "01" "11" "00");
    // SOS, length 8
    jpeg += QByteArray::fromHex("FFDA" "0008" "01" "01" "00" "00" "3F" "00");
    jpeg += jpegScanData(scanBytes);
    jpeg += QByteArray::fromHex("FFD9");
    return jpeg;
}

inline QByteArray mp4Atom(const QByteArray &type, const QByteArray &payload)
{
    return u32be(static_cast<quint32>(8 + payload.size())) + type + payload;
}

// Phone-style recording: ftyp, one big mdat, moov written last
inline QByteArray mp4Video(int mdatSize)
{
    const QByteArray ftyp = mp4Atom("ftyp", "isom" + u32be(512) + "isomiso2avc1mp41");
    const QByteArray moov = mp4Atom("moov", mp4Atom("mvhd", QByteArray(100, '\x01')) + mp4Atom("trak", randomBytes(6 * KB)));
    return ftyp + mp4Atom("mdat", randomBytes(mdatSize)) + moov;
}

// Streaming/meeting-style recording: ftyp, moov, then moof + mdat fragments of 256 KB
inline QByteArray fragmentedMp4Video(int approxSize)
{
    QByteArray file = mp4Atom("ftyp", "iso5" + u32be(512) + "iso5dash") + mp4Atom("moov", mp4Atom("mvhd", QByteArray(100, '\x01')));
    for (int fragment = 1; file.size() < approxSize; ++fragment) {
        file += mp4Atom("moof", mp4Atom("mfhd", u32be(0) + u32be(static_cast<quint32>(fragment))));
        file += mp4Atom("mdat", randomBytes(256 * KB));
    }
    return file;
}

// MPEG1 layer III 128 kbit/s 44.1 kHz frames (417 bytes) behind a small ID3v2 tag
inline QByteArray mp3Audio(int approxSize)
{
    QByteArray mp3 = QByteArray("ID3") + QByteArray::fromHex("0300" "00" "00000A00") + QByteArray(1280, '\0');
    while (mp3.size() < approxSize) {
        mp3 += QByteArray::fromHex("FFFB9000") + randomBytes(413);
    }
    return mp3;
}

inline QByteArray keepassDatabase(int size)
{
    // KDBX 4 signature + version, then the encrypted payload
    return QByteArray::fromHex("03D9A29A67FB4BB5" "00000400") + randomBytes(size);
}

inline QByteArray textDocument(int approxSize, const QString &topic)
{
    static const char *const sentences[] = {
        "Agenda for the weekly planning meeting and the follow-up actions.",
        "The quarterly figures were discussed; the revenue forecast was adjusted.",
        "Bitte die Unterlagen bis Freitag an die Buchhaltung weiterleiten.",
        // Split so "\xA9b" is not read as one hex escape; parenthesized for -Wstring-concatenation
        ("Le rapport annuel sera publi\xC3\xA9 au d\xC3\xA9" "but du mois prochain."),
        "Reminder: the backup rotation moves to the new NAS on the 15th.",
        "Lorem ipsum dolor sit amet, consectetur adipiscing elit, sed do eiusmod.",
    };
    QByteArray text = "# " + topic.toUtf8() + "\n\n";
    int line = 1;
    while (text.size() < approxSize) {
        text += QByteArray::number(line) + ". " + sentences[line % 6] + "\n";
        ++line;
    }
    return text;
}

inline QByteArray csvDocument(int approxSize)
{
    QByteArray text("date,account,description,amount,currency\n");
    int row = 0;
    while (text.size() < approxSize) {
        text += "2026-0" + QByteArray::number(1 + row % 9) + "-" + QByteArray::number(10 + row % 19)
            + ",ACC-" + QByteArray::number(1000 + row % 37)
            + ",Office supplies and travel expenses line " + QByteArray::number(row)
            + "," + QByteArray::number((row * 7919) % 100000) + "." + QByteArray::number(row % 100)
            + ",EUR\n";
        ++row;
    }
    return text;
}

inline int sizeBetween(int min, int max)
{
    return min + QRandomGenerator::global()->bounded(max - min + 1);
}

inline QString randomExtension(int length)
{
    static const char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    QString ext;
    for (int i = 0; i < length; ++i) {
        ext += QLatin1Char(alphabet[QRandomGenerator::global()->bounded(static_cast<int>(sizeof(alphabet) - 1))]);
    }
    return ext;
}

// ---------- the sandbox: a sync folder seeded with realistic files ----------

class Sandbox
{
public:
    /// Seeds a temporary folder of its own
    Sandbox()
    {
        if (!_dir.isValid()) {
            return;
        }
        _root = _dir.path();
        seed();
    }

    /// Seeds an existing folder, e.g. the local side of a FakeFolder
    explicit Sandbox(const QString &root)
        : _root(root)
    {
        seed();
    }

    bool isValid() const { return !_root.isEmpty(); }
    QString root() const { return _root; }
    QString absolute(const QString &relative) const { return QDir(_root).filePath(relative); }
    const QStringList &files() const { return _files; }

    /// Files a ransomware would encrypt: everything except the canary and the large files
    QStringList victims() const
    {
        QStringList result;
        for (const QString &file : _files) {
            if (file == QLatin1String("_canary.txt") || file.startsWith(QLatin1String("Large/"))) {
                continue;
            }
            result.append(file);
        }
        return result;
    }

    QStringList largeFiles() const
    {
        return _files.filter(QRegularExpression(QStringLiteral("^Large/")));
    }

    QStringList withSuffix(const QStringList &suffixes) const
    {
        QStringList result;
        for (const QString &file : _files) {
            if (suffixes.contains(QFileInfo(file).suffix().toLower())) {
                result.append(file);
            }
        }
        return result;
    }

    bool write(const QString &relative, const QByteArray &data)
    {
        const QString path = absolute(relative);
        QDir().mkpath(QFileInfo(path).absolutePath());
        QFile file(path);
        if (!file.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
            return false;
        }
        const bool ok = file.write(data) == data.size();
        file.close();
        if (ok && !_files.contains(relative)) {
            _files.append(relative);
        }
        return ok;
    }

    qint64 size(const QString &relative) const
    {
        return QFileInfo(absolute(relative)).size();
    }

    /// Overwrite [offset, offset + length) with random bytes, in place (what an in-place encryptor does)
    bool encryptRange(const QString &relative, qint64 offset, qint64 length)
    {
        QFile file(absolute(relative));
        if (!file.open(QIODevice::ReadWrite)) {
            return false;
        }
        const qint64 end = qMin(file.size(), offset + length);
        if (offset >= end || !file.seek(offset)) {
            return false;
        }
        const QByteArray noise = randomBytes(static_cast<int>(end - offset));
        return file.write(noise) == noise.size();
    }

    /// Replace the whole content with random bytes of the same size (+ optional trailer)
    bool encryptWhole(const QString &relative, const QByteArray &trailer = QByteArray())
    {
        const qint64 oldSize = size(relative);
        return write(relative, randomBytes(static_cast<int>(oldSize)) + trailer);
    }

    /// Encrypt the whole file into a new name and remove the original
    bool encryptToNewName(const QString &from, const QString &to)
    {
        const qint64 oldSize = size(from);
        if (!write(to, randomBytes(static_cast<int>(oldSize)))) {
            return false;
        }
        return remove(from);
    }

    bool rename(const QString &from, const QString &to)
    {
        if (!QFile::rename(absolute(from), absolute(to))) {
            return false;
        }
        _files.removeAll(from);
        _files.append(to);
        return true;
    }

    bool remove(const QString &relative)
    {
        _files.removeAll(relative);
        return QFile::remove(absolute(relative));
    }

private:
    void seed()
    {
        // Folders in the order the discovery lists them (alphabetical)
        // Documents
        write(QStringLiteral("Documents/report-q1.docx"), officeDocument(sizeBetween(40 * KB, 200 * KB)));
        write(QStringLiteral("Documents/report-q2.docx"), officeDocument(sizeBetween(40 * KB, 200 * KB)));
        write(QStringLiteral("Documents/proposal.docx"), officeDocument(sizeBetween(80 * KB, 300 * KB)));
        write(QStringLiteral("Documents/minutes.docx"), officeDocument(sizeBetween(20 * KB, 60 * KB)));
        write(QStringLiteral("Documents/handbook.pdf"), pdfDocument(sizeBetween(100 * KB, 300 * KB)));
        write(QStringLiteral("Documents/contract.pdf"), pdfDocument(sizeBetween(60 * KB, 200 * KB)));
        write(QStringLiteral("Documents/invoice-2026-03.pdf"), pdfDocument(sizeBetween(20 * KB, 80 * KB)));
        write(QStringLiteral("Documents/thesis.pdf"), pdfDocument(sizeBetween(200 * KB, 300 * KB)));
        // Finance
        write(QStringLiteral("Finance/budget.xlsx"), officeDocument(sizeBetween(30 * KB, 120 * KB)));
        write(QStringLiteral("Finance/forecast.xlsx"), officeDocument(sizeBetween(30 * KB, 120 * KB)));
        write(QStringLiteral("Finance/ledger.xlsx"), officeDocument(sizeBetween(100 * KB, 300 * KB)));
        write(QStringLiteral("Finance/expenses.csv"), csvDocument(sizeBetween(20 * KB, 60 * KB)));
        write(QStringLiteral("Finance/accounts.csv"), csvDocument(sizeBetween(20 * KB, 60 * KB)));
        // Media
        write(QStringLiteral("Media/holiday.mp4"), mp4Video(sizeBetween(200 * KB, 300 * KB)));
        write(QStringLiteral("Media/demo.mp4"), mp4Video(sizeBetween(100 * KB, 300 * KB)));
        // Notes
        write(QStringLiteral("Notes/todo.txt"), textDocument(sizeBetween(20 * KB, 40 * KB), QStringLiteral("Todo")));
        write(QStringLiteral("Notes/meeting.txt"), textDocument(sizeBetween(20 * KB, 60 * KB), QStringLiteral("Meeting")));
        write(QStringLiteral("Notes/ideas.md"), textDocument(sizeBetween(20 * KB, 40 * KB), QStringLiteral("Ideas")));
        write(QStringLiteral("Notes/README.md"), textDocument(sizeBetween(20 * KB, 30 * KB), QStringLiteral("Readme")));
        write(QStringLiteral("Notes/changelog.txt"), textDocument(sizeBetween(20 * KB, 40 * KB), QStringLiteral("Changelog")));
        // Photos
        for (int i = 1; i <= 6; ++i) {
            write(QStringLiteral("Photos/IMG_%1.jpg").arg(i, 4, 10, QLatin1Char('0')),
                  jpegImage(sizeBetween(80 * KB, 300 * KB)));
        }
        write(QStringLiteral("Photos/diagram.png"), pngImage(sizeBetween(40 * KB, 200 * KB)));
        write(QStringLiteral("Photos/logo.png"), pngImage(sizeBetween(20 * KB, 60 * KB)));
        write(QStringLiteral("Photos/screenshot.png"), pngImage(sizeBetween(100 * KB, 300 * KB)));
        // Password manager
        write(QStringLiteral("Vault/passwords.kdbx"), keepassDatabase(sizeBetween(20 * KB, 80 * KB)));
        // Canary placed by the client
        write(QStringLiteral("_canary.txt"), textDocument(2 * KB, QStringLiteral("Canary - do not modify")));
        // Larger files for the chunked-encryption scenarios (3-4 MB). The
        // first three carry structure all over the file (ZIP local headers,
        // PDF objects, MP4 fragment headers); the phone video and the PNG
        // are one compressed blob with a header and a trailer.
        write(QStringLiteral("Large/archive.docx"), officeDocument(sizeBetween(3 * MB, 4 * MB)));
        write(QStringLiteral("Large/scan.pdf"), pdfDocument(sizeBetween(3 * MB, 4 * MB)));
        write(QStringLiteral("Large/recording.mp4"), fragmentedMp4Video(sizeBetween(3 * MB, 4 * MB) + 8 * KB));
        write(QStringLiteral("Large/photo.jpg"), jpegImage(sizeBetween(3 * MB, 4 * MB)));
        write(QStringLiteral("Large/podcast.mp3"), mp3Audio(sizeBetween(3 * MB, 4 * MB)));
        write(QStringLiteral("Large/video.mp4"), mp4Video(sizeBetween(3 * MB, 4 * MB)));
        write(QStringLiteral("Large/poster.png"), pngImage(sizeBetween(3 * MB, 4 * MB)));
    }

    QTemporaryDir _dir;
    QString _root;
    QStringList _files;
};

} // namespace KillSwitchTestUtils
