package app.revanced.extension.shared.patches.spoof.requests

import android.content.ContextWrapper
import android.util.Log
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import app.revanced.extension.shared.innertube.client.YouTubeClient.ClientType
import app.revanced.extension.shared.innertube.requests.InnerTubeRoutes
import app.revanced.extension.shared.patches.auth.YouTubeVRAuthPatch
import app.revanced.extension.shared.settings.preference.SharedPrefCategory
import app.revanced.extension.shared.utils.Utils
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.ServerSocket
import java.net.SocketException
import java.net.URL
import java.nio.charset.StandardCharsets
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicInteger

/**
 * Instrumentation tests executed on a real Android runtime / emulator against a local
 * loopback ServerSocket that tracks TCP connections, Authorization headers, and HTTP bodies separately.
 */
@RunWith(AndroidJUnit4::class)
class VrAuthTransmitRaceAndroidTest {

    companion object {
        private const val TAG = "RVX_P1_1_TEST"
        private const val FAKE_TOKEN = "Bearer fake-old-vr-token"
    }

    data class ServerSnapshot(
        val connectionsAccepted: Int,
        val authHeadersReceived: Int,
        val receivedAuthValues: List<String>,
        val bodiesReceived: Int,
        val totalBodyBytes: Int,
    )

    private class LoopbackCaptureServer : AutoCloseable {
        private val serverSocket = ServerSocket(0, 50, InetAddress.getByName("127.0.0.1"))
        val port: Int = serverSocket.localPort
        val baseUrl: String = "http://127.0.0.1:$port/"

        private val connectionsAccepted = AtomicInteger(0)
        private val authHeadersReceived = AtomicInteger(0)
        private val receivedAuthValues = CopyOnWriteArrayList<String>()
        private val bodiesReceived = AtomicInteger(0)
        private val totalBodyBytes = AtomicInteger(0)

        @Volatile
        private var running = true

        private val acceptThread = Thread {
            while (running) {
                try {
                    val socket = serverSocket.accept()
                    connectionsAccepted.incrementAndGet()
                    Thread {
                        socket.use { client ->
                            client.soTimeout = 1500
                            val input = BufferedInputStream(client.getInputStream())
                            val headerBlock = readHeaderLines(input) ?: return@Thread
                            var authHeader: String? = null
                            var contentLength = -1
                            for (line in headerBlock) {
                                val colon = line.indexOf(':')
                                if (colon > 0) {
                                    val name = line.substring(0, colon).trim()
                                    val value = line.substring(colon + 1).trim()
                                    if (name.equals("Authorization", ignoreCase = true)) {
                                        authHeader = value
                                    } else if (name.equals("Content-Length", ignoreCase = true)) {
                                        contentLength = value.toIntOrNull() ?: -1
                                    }
                                }
                            }
                            if (authHeader != null) {
                                authHeadersReceived.incrementAndGet()
                                receivedAuthValues.add(authHeader)
                            }

                            val bodyBytes = readBody(input, contentLength)
                            if (bodyBytes.isNotEmpty()) {
                                bodiesReceived.incrementAndGet()
                                totalBodyBytes.addAndGet(bodyBytes.size)
                            }

                            val statusLine = if (bodyBytes.isNotEmpty()) {
                                "HTTP/1.1 200 OK"
                            } else {
                                "HTTP/1.1 400 Bad Request"
                            }
                            try {
                                val resp = (
                                    "$statusLine\r\n" +
                                        "Content-Length: 0\r\n" +
                                        "Connection: close\r\n\r\n"
                                    ).toByteArray(StandardCharsets.US_ASCII)
                                client.getOutputStream().write(resp)
                                client.getOutputStream().flush()
                            } catch (_: Exception) {
                            }
                        }
                    }.start()
                } catch (_: SocketException) {
                    if (!running) break
                } catch (_: Exception) {
                    if (!running) break
                }
            }
        }.apply {
            isDaemon = true
            start()
        }

        private fun readLineCrlf(input: BufferedInputStream): String? {
            val baos = ByteArrayOutputStream()
            while (true) {
                val b = try {
                    input.read()
                } catch (_: Exception) {
                    return if (baos.size() > 0) baos.toString("ISO-8859-1") else null
                }
                if (b == -1) {
                    return if (baos.size() > 0) baos.toString("ISO-8859-1") else null
                }
                if (b == '\n'.code) {
                    val bytes = baos.toByteArray()
                    val len = if (bytes.isNotEmpty() && bytes[bytes.size - 1] == '\r'.code.toByte()) {
                        bytes.size - 1
                    } else {
                        bytes.size
                    }
                    return String(bytes, 0, len, StandardCharsets.ISO_8859_1)
                }
                baos.write(b)
            }
        }

        private fun readHeaderLines(input: BufferedInputStream): List<String>? {
            val requestLine = readLineCrlf(input) ?: return null
            val lines = ArrayList<String>()
            lines.add(requestLine)
            while (true) {
                val line = readLineCrlf(input) ?: break
                if (line.isEmpty()) break
                lines.add(line)
            }
            return lines
        }

        private fun readBody(input: BufferedInputStream, contentLength: Int): ByteArray {
            val baos = ByteArrayOutputStream()
            if (contentLength >= 0) {
                val buf = ByteArray(1024)
                var remaining = contentLength
                while (remaining > 0) {
                    val read = try {
                        input.read(buf, 0, minOf(buf.size, remaining))
                    } catch (_: Exception) {
                        -1
                    }
                    if (read <= 0) break
                    baos.write(buf, 0, read)
                    remaining -= read
                }
                return baos.toByteArray()
            }
            val buf = ByteArray(1024)
            while (true) {
                val read = try {
                    input.read(buf)
                } catch (_: Exception) {
                    -1
                }
                if (read <= 0) break
                baos.write(buf, 0, read)
            }
            return baos.toByteArray()
        }

        fun snapshot(): ServerSnapshot = ServerSnapshot(
            connectionsAccepted = connectionsAccepted.get(),
            authHeadersReceived = authHeadersReceived.get(),
            receivedAuthValues = receivedAuthValues.toList(),
            bodiesReceived = bodiesReceived.get(),
            totalBodyBytes = totalBodyBytes.get(),
        )

        override fun close() {
            running = false
            try {
                serverSocket.close()
            } catch (_: Exception) {
            }
            acceptThread.join(1000)
        }
    }

    private lateinit var server: LoopbackCaptureServer

    @Before
    fun setUp() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val versionName = try {
            context.packageManager.getPackageInfo(context.packageName, 0).versionName
        } catch (_: Exception) {
            null
        }
        val effectiveContext = if (versionName == null) {
            object : ContextWrapper(context) {
                override fun getPackageName(): String = "android"
            }
        } else {
            context
        }
        Utils.setContext(effectiveContext)
        resetAuthState()
        server = LoopbackCaptureServer()
    }

    @After
    fun tearDown() {
        try {
            if (::server.isInitialized) {
                server.close()
            }
        } finally {
            resetAuthState()
        }
    }

    private fun resetAuthState() {
        YouTubeVRAuthPatch.clearAll()
    }

    private fun seedFakeVrSession(
        authHeader: String = FAKE_TOKEN,
        softTtlMs: Long = 1_770_000L,
        hardTtlMs: Long = 3_540_000L,
    ) {
        val clazz = YouTubeVRAuthPatch::class.java
        val lock = clazz.getDeclaredField("AUTH_LOCK").apply { isAccessible = true }.get(null)!!
        synchronized(lock) {
            val prefs = clazz.getDeclaredField("preferences").apply { isAccessible = true }
                .get(null) as SharedPrefCategory
            prefs.saveString("youtube_vr_auth_device_code", "fake_device_code")
            prefs.saveString("youtube_vr_auth_refresh_token", "fake_refresh_token")
            val now = System.currentTimeMillis()
            clazz.getDeclaredField("lastTimeAccessTokenUpdated").apply { isAccessible = true }
                .setLong(null, now)
            clazz.getDeclaredField("accessTokenExpiration").apply { isAccessible = true }
                .setLong(null, softTtlMs)
            clazz.getDeclaredField("accessTokenHardExpiration").apply { isAccessible = true }
                .setLong(null, now + hardTtlMs)
            clazz.getDeclaredField("authorization").apply { isAccessible = true }
                .set(null, authHeader)
            clazz.getDeclaredField("inFlightRefresh").apply { isAccessible = true }
                .set(null, null)
        }
    }

    private fun setHardExpirationPast() {
        val clazz = YouTubeVRAuthPatch::class.java
        val lock = clazz.getDeclaredField("AUTH_LOCK").apply { isAccessible = true }.get(null)!!
        synchronized(lock) {
            clazz.getDeclaredField("accessTokenHardExpiration").apply { isAccessible = true }
                .setLong(null, System.currentTimeMillis() - 1_000L)
        }
    }

    private fun reportCase(caseName: String, snap: ServerSnapshot) {
        val msg = "ANDROID_P1_1_REPORT case=$caseName connections=${snap.connectionsAccepted} " +
            "headers_received=${snap.authHeadersReceived} bodies_received=${snap.bodiesReceived} " +
            "total_body_bytes=${snap.totalBodyBytes} auth_values=${snap.receivedAuthValues}"
        Log.i(TAG, msg)
        println(msg)
    }

    @Test
    fun case1_v5Baseline_httpUrlConnection_preConnectDisconnect() {
        seedFakeVrSession()
        val body = "{\"videoId\":\"test\"}".toByteArray(StandardCharsets.UTF_8)
        val conn = (URL(server.baseUrl + "youtubei/v1/player?alt=proto").openConnection() as HttpURLConnection).apply {
            requestMethod = "POST"
            doOutput = true
            connectTimeout = 3000
            readTimeout = 3000
            setRequestProperty("Content-Type", "application/json")
            setRequestProperty("Authorization", FAKE_TOKEN)
            setFixedLengthStreamingMode(body.size)
        }

        // Reproduce Astra's exact order against v5 HttpURLConnection:
        // 1. Pre-check passes
        assertTrue(YouTubeVRAuthPatch.isAuthorizationStillValid(FAKE_TOKEN))
        // 2. clearAll() + pre-connect disconnect() finish
        YouTubeVRAuthPatch.clearAll()
        conn.disconnect()
        // 3. Open outputStream (without calling write) — check whether Android leaks headers
        try {
            conn.outputStream
            conn.responseCode
        } catch (_: Exception) {
        } finally {
            try {
                conn.disconnect()
            } catch (_: Exception) {
            }
        }
        Thread.sleep(200)
        reportCase("case1_v5_httpUrlConnection_baseline", server.snapshot())
    }

    @Test
    fun case2_v6Fix_postCheck_clearAll_beforeExecute_zeroHeadersZeroBodies() {
        seedFakeVrSession()
        val body = "{\"videoId\":\"test\"}".toByteArray(StandardCharsets.UTF_8)
        val headers = mapOf("Authorization" to FAKE_TOKEN)
        val prepared = StreamingDataRequest.prepareAuthenticatedVrRequest(
            server.baseUrl,
            InnerTubeRoutes.getStreamingDataRoute("t"),
            ClientType.ANDROID_VR,
            body,
            headers,
            FAKE_TOKEN,
        )
        assertNotNull("Expected initial prepareAuthenticatedVrRequest to succeed", prepared)
        assertTrue(prepared!!.handle.isActive())

        // Exact P1-1 sequence: first check passed -> clearAll() completes -> executePreparedVrCall() runs
        YouTubeVRAuthPatch.clearAll()
        assertFalse(prepared.handle.isActive())
        assertTrue("OkHttp Call.cancel() must already be armed", prepared.call.isCanceled())

        val responseBytes = StreamingDataRequest.executePreparedVrCall(prepared, "vid_case2")
        assertNull(responseBytes)
        Thread.sleep(150)

        val snap = server.snapshot()
        reportCase("case2_v6_postCheck_clearAll_beforeExecute", snap)
        assertEquals("Server must accept 0 TCP connections", 0, snap.connectionsAccepted)
        assertEquals("Server must receive 0 Authorization headers", 0, snap.authHeadersReceived)
        assertEquals("Server must receive 0 request bodies", 0, snap.bodiesReceived)
    }

    @Test
    fun case3_v6PositiveControl_noReset_serverReceivesHeaderAndBody() {
        seedFakeVrSession()
        val body = "{\"videoId\":\"ok\"}".toByteArray(StandardCharsets.UTF_8)
        val headers = mapOf("Authorization" to FAKE_TOKEN)
        val prepared = StreamingDataRequest.prepareAuthenticatedVrRequest(
            server.baseUrl,
            InnerTubeRoutes.getStreamingDataRoute("t"),
            ClientType.ANDROID_VR,
            body,
            headers,
            FAKE_TOKEN,
        )
        assertNotNull(prepared)

        val responseBytes = StreamingDataRequest.executePreparedVrCall(prepared!!, "vid_case3")
        assertNotNull(responseBytes)
        Thread.sleep(100)

        val snap = server.snapshot()
        reportCase("case3_v6_positiveControl", snap)
        assertEquals(1, snap.authHeadersReceived)
        assertEquals(listOf(FAKE_TOKEN), snap.receivedAuthValues)
        assertEquals(1, snap.bodiesReceived)
        assertTrue(snap.totalBodyBytes > 0)
    }

    @Test
    fun case4_v6NaturalHardExpiry_postCheck_beforeExecute_zeroHeadersZeroBodies() {
        seedFakeVrSession()
        val body = "{\"videoId\":\"expired\"}".toByteArray(StandardCharsets.UTF_8)
        val headers = mapOf("Authorization" to FAKE_TOKEN)
        val prepared = StreamingDataRequest.prepareAuthenticatedVrRequest(
            server.baseUrl,
            InnerTubeRoutes.getStreamingDataRoute("t"),
            ClientType.ANDROID_VR,
            body,
            headers,
            FAKE_TOKEN,
        )
        assertNotNull(prepared)

        setHardExpirationPast()
        val responseBytes = StreamingDataRequest.executePreparedVrCall(prepared!!, "vid_case4")
        assertNull(responseBytes)
        Thread.sleep(150)

        val snap = server.snapshot()
        reportCase("case4_v6_naturalHardExpiry", snap)
        assertEquals(0, snap.connectionsAccepted)
        assertEquals(0, snap.authHeadersReceived)
        assertEquals(0, snap.bodiesReceived)
    }

    @Test
    fun case5_v6AlreadyStartedVsPostReset_separation() {
        seedFakeVrSession()
        val bodyA = "{\"videoId\":\"reqA\"}".toByteArray(StandardCharsets.UTF_8)
        val headersA = mapOf("Authorization" to FAKE_TOKEN)
        val prepA = StreamingDataRequest.prepareAuthenticatedVrRequest(
            server.baseUrl,
            InnerTubeRoutes.getStreamingDataRoute("t"),
            ClientType.ANDROID_VR,
            bodyA,
            headersA,
            FAKE_TOKEN,
        )
        assertNotNull(prepA)
        val resA = StreamingDataRequest.executePreparedVrCall(prepA!!, "vid_reqA")
        assertNotNull(resA)

        YouTubeVRAuthPatch.clearAll()
        assertEquals("", YouTubeVRAuthPatch.getValidAuthorization())

        // Request B initiated AFTER reset must abort cleanly and transmit +0 headers / +0 bodies
        val prepB = StreamingDataRequest.prepareAuthenticatedVrRequest(
            server.baseUrl,
            InnerTubeRoutes.getStreamingDataRoute("t"),
            ClientType.ANDROID_VR,
            "{\"videoId\":\"reqB\"}".toByteArray(StandardCharsets.UTF_8),
            mapOf("Authorization" to FAKE_TOKEN),
            FAKE_TOKEN,
        )
        assertNull(prepB)
        Thread.sleep(100)

        val snap = server.snapshot()
        reportCase("case5_v6_alreadyStartedVsPostReset", snap)
        assertEquals(1, snap.authHeadersReceived)
        assertEquals(1, snap.bodiesReceived)
    }

    @Test
    fun case6_optionalIntentionalFailureProbe() {
        val flag = InstrumentationRegistry.getArguments().getString("forceIntentionalFailure", "false")
        reportCase("case6_optionalIntentionalFailureProbe", server.snapshot())
        if (flag.equals("true", ignoreCase = true)) {
            fail("Intentional CI failure probe: verifies non-zero Gradle exit fails workflow")
        }
    }
}
