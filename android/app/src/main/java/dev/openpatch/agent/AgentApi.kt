package dev.openpatch.agent

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.FileOutputStream
import java.net.HttpURLConnection
import java.net.URL
import java.util.concurrent.TimeUnit

class AgentApiException(message: String, val status: Int = 0) : Exception(message)

/**
 * The OpenPatch agent protocol over HTTP(S). Uses HttpURLConnection so the APK
 * has no third-party dependencies; every call is outbound-only.
 */
object AgentApi {
    private const val TIMEOUT_MS = 20_000

    private fun validateBase(raw: String): String {
        val base = raw.trim().trimEnd('/')
        if (!base.startsWith("http://") && !base.startsWith("https://")) {
            throw AgentApiException("Server URL must start with http:// or https://")
        }
        return base
    }

    private fun request(
        serverUrl: String,
        path: String,
        method: String,
        body: JSONObject? = null,
        bearer: String? = null,
        accept: String? = null,
    ): JSONObject {
        val url = URL(validateBase(serverUrl) + path)
        val connection = (url.openConnection() as HttpURLConnection).apply {
            requestMethod = method
            connectTimeout = TIMEOUT_MS
            readTimeout = TIMEOUT_MS
            setRequestProperty("Accept", accept ?: "application/json")
            setRequestProperty("User-Agent", "OpenPatch-Android/${BuildConfig.AGENT_VERSION}")
            if (bearer != null) setRequestProperty("Authorization", "Bearer $bearer")
            if (body != null) {
                doOutput = true
                setRequestProperty("Content-Type", "application/json")
            }
        }
        try {
            if (body != null) {
                connection.outputStream.use { it.write(body.toString().toByteArray(Charsets.UTF_8)) }
            }
            val status = connection.responseCode
            val stream = if (status in 200..299) connection.inputStream else connection.errorStream
            val text = stream?.bufferedReader()?.use { it.readText() }.orEmpty()
            if (status !in 200..299) {
                val message = runCatching { JSONObject(text).getJSONObject("error").getString("message") }
                    .getOrElse { text.take(180) }
                throw AgentApiException(if (message.isBlank()) "HTTP $status" else message, status)
            }
            return if (text.isBlank()) JSONObject() else JSONObject(text)
        } finally {
            connection.disconnect()
        }
    }

    fun register(
        serverUrl: String,
        token: String,
        hostname: String,
        osVersion: String,
        osBuild: String,
        kernel: String,
        arch: String,
        securityPatch: String,
    ): JSONObject {
        val body = JSONObject()
            .put("token", token)
            .put("hostname", hostname)
            .put("os_type", "android")
            .put("os_version", osVersion)
            .put("os_build", osBuild)
            .put("kernel_version", kernel)
            .put("arch", arch)
            .put("agent_version", BuildConfig.AGENT_VERSION)
            .put("agent_privilege", "user")
            .put("network_mode", "online")
            .put("tags", JSONArray().put("android").put("mobile").put("patch-level:$securityPatch"))
        return request(serverUrl, "/api/v1/agents/register", "POST", body)
    }

    fun heartbeat(context: Context): JSONObject {
        val body = JSONObject()
            .put("node_id", AgentConfig.nodeId(context))
            .put("status", "online")
            .put("agent_version", BuildConfig.AGENT_VERSION)
            .put("agent_privilege", "user")
            .put("network_mode", "online")
        return request(AgentConfig.serverUrl(context), "/api/v1/agents/heartbeat", "POST", body, AgentConfig.secret(context))
    }

    fun inventory(context: Context, inventory: JSONObject): JSONObject {
        return request(AgentConfig.serverUrl(context), "/api/v1/agents/inventory", "POST", inventory, AgentConfig.secret(context))
    }

    fun tasks(context: Context): JSONArray {
        val payload = request(AgentConfig.serverUrl(context), "/api/v1/agents/tasks", "GET", null, AgentConfig.secret(context))
        return payload.optJSONArray("tasks") ?: JSONArray()
    }

    fun report(context: Context, taskId: String, status: String, exitCode: Int, output: String) {
        val body = JSONObject()
            .put("status", status)
            .put("exit_code", exitCode)
            .put("output", output.take(4000))
        request(
            AgentConfig.serverUrl(context),
            "/api/v1/agents/tasks/$taskId/result",
            "POST",
            body,
            AgentConfig.secret(context),
        )
    }

    /** Download a patch artifact with the agent secret; resumes are not needed for APKs. */
    fun download(context: Context, url: String, target: File): File {
        val absolute = if (url.startsWith("http://") || url.startsWith("https://")) url
        else validateBase(AgentConfig.serverUrl(context)) + "/" + url.trimStart('/')
        val connection = (URL(absolute).openConnection() as HttpURLConnection).apply {
            requestMethod = "GET"
            connectTimeout = TIMEOUT_MS
            readTimeout = 60_000
            setRequestProperty("Authorization", "Bearer ${AgentConfig.secret(context)}")
            setRequestProperty("User-Agent", "OpenPatch-Android/${BuildConfig.AGENT_VERSION}")
        }
        try {
            val status = connection.responseCode
            if (status !in 200..299) throw AgentApiException("Download failed with HTTP $status", status)
            target.parentFile?.mkdirs()
            connection.inputStream.use { input ->
                FileOutputStream(target).use { output ->
                    val buffer = ByteArray(64 * 1024)
                    var total = 0L
                    while (true) {
                        val read = input.read(buffer)
                        if (read <= 0) break
                        total += read
                        if (total > 512L * 1024 * 1024) throw AgentApiException("Artifact is larger than 512 MB")
                        output.write(buffer, 0, read)
                    }
                }
            }
            return target
        } finally {
            connection.disconnect()
        }
    }

    fun now(): String = java.time.Instant.ofEpochMilli(System.currentTimeMillis()).toString()

    @Suppress("unused")
    fun waitForRetry(seconds: Long) = TimeUnit.SECONDS.sleep(seconds)
}
