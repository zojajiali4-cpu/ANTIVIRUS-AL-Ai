package com.antivirusalai.engine

import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest
import java.util.zip.Adler32

/**
 * Builds small structurally valid DEX fixtures for JVM tests.
 * Only ASCII strings are needed by the current string-reference fixtures.
 */
internal object DexTestFixtures {
    private const val HEADER_SIZE = 0x70
    private val MAGIC = byteArrayOf(
        0x64, 0x65, 0x78, 0x0a, 0x30, 0x33, 0x35, 0x00
    )

    fun emptyValidDex(): ByteArray = buildDex(emptyList())

    fun dexWithString(value: String): ByteArray {
        require(value.all { it.code in 0x01..0x7f }) {
            "DEX test fixture accepts non-NUL ASCII strings only"
        }
        return buildDex(listOf(value))
    }

    private fun buildDex(strings: List<String>): ByteArray {
        val stringIdsOffset = HEADER_SIZE
        val stringIdsSize = strings.size
        val stringDataOffset = stringIdsOffset + stringIdsSize * 4
        val data = ByteArrayOutputStream()
        strings.forEach { value ->
            writeUleb128(data, value.length)
            data.write(value.toByteArray(Charsets.US_ASCII))
            data.write(0)
        }
        val stringData = data.toByteArray()
        val mapOffset = align4(stringDataOffset + stringData.size)
        val mapItemCount = 2 + if (strings.isEmpty()) 0 else 2
        val fileSize = mapOffset + 4 + mapItemCount * 12
        val bytes = ByteArray(fileSize)
        MAGIC.copyInto(bytes)
        val buffer = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)

        buffer.putInt(32, fileSize)
        buffer.putInt(36, HEADER_SIZE)
        buffer.putInt(40, 0x12345678)
        buffer.putInt(52, mapOffset)

        if (strings.isNotEmpty()) {
            buffer.putInt(56, stringIdsSize)
            buffer.putInt(60, stringIdsOffset)
        }

        buffer.putInt(104, fileSize - stringDataOffset)
        buffer.putInt(108, stringDataOffset)

        strings.forEachIndexed { index, _ ->
            buffer.putInt(stringIdsOffset + index * 4, stringDataOffset)
        }
        stringData.copyInto(bytes, stringDataOffset)

        // The DEX map is ordered by file offset. Each map item is:
        // ushort type, ushort unused, uint size, uint offset.
        var cursor = mapOffset
        buffer.putInt(cursor, mapItemCount)
        cursor += 4

        fun mapItem(type: Int, count: Int, offset: Int) {
            buffer.putShort(cursor, type.toShort())
            buffer.putShort(cursor + 2, 0)
            buffer.putInt(cursor + 4, count)
            buffer.putInt(cursor + 8, offset)
            cursor += 12
        }

        mapItem(type = 0x0000, count = 1, offset = 0) // header_item
        if (strings.isNotEmpty()) {
            mapItem(type = 0x0001, count = stringIdsSize, offset = stringIdsOffset)
            mapItem(type = 0x2002, count = strings.size, offset = stringDataOffset)
        }
        mapItem(type = 0x1000, count = 1, offset = mapOffset) // map_list

        updateIntegrityFields(bytes)
        return bytes
    }

    private fun writeUleb128(output: ByteArrayOutputStream, value: Int) {
        var remaining = value
        do {
            var next = remaining and 0x7f
            remaining = remaining ushr 7
            if (remaining != 0) next = next or 0x80
            output.write(next)
        } while (remaining != 0)
    }

    private fun align4(value: Int): Int = (value + 3) and -4

    private fun updateIntegrityFields(bytes: ByteArray) {
        val signature = MessageDigest.getInstance("SHA-1")
            .digest(bytes.copyOfRange(32, bytes.size))
        signature.copyInto(bytes, destinationOffset = 12)

        val checksum = Adler32().apply {
            update(bytes, 12, bytes.size - 12)
        }.value
        ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN).putInt(8, checksum.toInt())
    }
}
