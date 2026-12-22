package dev.opentiara.companion

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream

class FrameStreamParserTest {
    private fun appendFrame(out: ByteArrayOutputStream, seq: Int, fps: Int, bytes: ByteArray) {
        val header = "--tiaraframe\r\n" +
            "Content-Type: image/jpeg\r\n" +
            "Content-Length: ${bytes.size}\r\n" +
            "X-Tiara-Frame-Seq: $seq\r\n" +
            "X-Tiara-Fps: $fps\r\n\r\n"
        out.write(header.toByteArray(Charsets.UTF_8))
        out.write(bytes)
        out.write("\r\n".toByteArray(Charsets.UTF_8))
    }

    @Test
    fun parsesBinaryMultipartFramesAndStopsEarlyWhenCallbackReturnsFalse() {
        val frame1Bytes = byteArrayOf(0xFF.toByte(), 0xD8.toByte(), 0x01, 0x02, 0xFF.toByte(), 0xD9.toByte())
        val frame2Bytes = byteArrayOf(0xFF.toByte(), 0xD8.toByte(), 0x03, 0x04, 0x05, 0xFF.toByte(), 0xD9.toByte())
        val streamBytes = ByteArrayOutputStream().apply {
            appendFrame(this, seq = 1, fps = 12, bytes = frame1Bytes)
            appendFrame(this, seq = 2, fps = 10, bytes = frame2Bytes)
            appendFrame(this, seq = 3, fps = 8, bytes = frame1Bytes)
        }.toByteArray()

        val received = mutableListOf<BlindOtpClient.BinaryStreamFrame>()
        val count = BlindOtpClient.parseMultipartFrames(
            input = ByteArrayInputStream(streamBytes),
            onFrame = { frame ->
                received.add(frame)
                received.size < 2
            },
        )

        assertEquals(2, count)
        assertEquals(2, received.size)
        assertEquals("image/jpeg", received[0].contentType)
        assertEquals(1, received[0].seq)
        assertEquals(12, received[0].fps)
        assertArrayEquals(frame1Bytes, received[0].bytes)
        assertEquals(2, received[1].seq)
        assertEquals(10, received[1].fps)
        assertArrayEquals(frame2Bytes, received[1].bytes)
    }
}
