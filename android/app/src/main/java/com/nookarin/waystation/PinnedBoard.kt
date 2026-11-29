package com.nookarin.waystation

import android.annotation.SuppressLint
import android.net.http.SslError
import android.webkit.SslErrorHandler
import android.webkit.WebResourceRequest
import android.webkit.WebView
import android.webkit.WebViewClient
import java.net.URL
import java.security.MessageDigest
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import javax.net.ssl.HostnameVerifier
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager

/**
 * The Departures Board is served over HTTPS with the Station's own CA. Android
 * apps do not trust user-installed CAs, so instead of installing it the app
 * pins it (AND-3): the ticket carries the CA's SHA-256 fingerprint, the app
 * downloads the CA certificate from the Board, accepts it only if it matches
 * that fingerprint, and then accepts Board certificates only if that CA signed
 * them.
 */
class PinnedCa private constructor(private val ca: X509Certificate) {

    /**
     * True if [leaf] is currently valid, was signed by the pinned CA with a
     * modern algorithm, is not itself a CA, and names [host] (as an IP or DNS
     * subject alternative name). Binding to the host matters: this CA may have
     * signed certificates for other names, which must not pass for the Board.
     */
    fun trusts(leaf: X509Certificate, host: String): Boolean = try {
        leaf.checkValidity()
        val alg = leaf.sigAlgName.uppercase()
        require(!alg.startsWith("MD5") && !alg.startsWith("SHA1")) { "weak signature" }
        require(leaf.basicConstraints == -1) { "leaf is a CA" }
        leaf.verify(ca.publicKey)
        val names = leaf.subjectAlternativeNames.orEmpty().mapNotNull { it.getOrNull(1)?.toString() }
        names.any { it.equals(host, ignoreCase = true) }
    } catch (e: Exception) {
        false
    }

    companion object {
        private const val MAX_CA_BYTES = 16 * 1024

        /** Fingerprint in the ticket's form: upper-case hex pairs joined by colons. */
        fun fingerprint(cert: X509Certificate): String =
            MessageDigest.getInstance("SHA-256").digest(cert.encoded)
                .joinToString(":") { "%02X".format(it) }

        /**
         * Fetches `<board>/ca.crt` and returns the pin if the certificate matches
         * [expectedFingerprint]. The connection itself is not trusted (the CA is
         * what establishes trust); the fingerprint check is the authentication,
         * and the traffic is inside the WireGuard tunnel regardless.
         */
        @SuppressLint("CustomX509TrustManager", "TrustAllX509TrustManager")
        fun fetch(boardUrl: String, expectedFingerprint: String): PinnedCa {
            val all = arrayOf<TrustManager>(object : X509TrustManager {
                override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) {}
                override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {}
                override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
            })
            val ctx = SSLContext.getInstance("TLS").apply { init(null, all, null) }
            val conn = URL(boardUrl.trimEnd('/') + "/ca.crt").openConnection() as HttpsURLConnection
            conn.sslSocketFactory = ctx.socketFactory
            conn.hostnameVerifier = HostnameVerifier { _, _ -> true }
            conn.instanceFollowRedirects = false
            conn.connectTimeout = 10_000
            conn.readTimeout = 10_000
            try {
                require(conn.responseCode == 200) { "The Board did not return its certificate authority." }
                val body = conn.inputStream.use { it.readNBytes(MAX_CA_BYTES + 1) }
                require(body.size <= MAX_CA_BYTES) { "The certificate authority is unexpectedly large." }
                val cert = CertificateFactory.getInstance("X.509").generateCertificate(body.inputStream()) as X509Certificate
                require(fingerprint(cert).equals(expectedFingerprint, ignoreCase = true)) {
                    "The Station's certificate authority does not match your ticket. Not opening the Board."
                }
                return PinnedCa(cert)
            } finally {
                conn.disconnect()
            }
        }
    }
}

/** A WebViewClient that stays on the Board's origin and trusts only the pinned CA. */
class PinnedWebViewClient(
    private val pin: PinnedCa,
    private val boardUrl: String,
) : WebViewClient() {

    override fun onReceivedSslError(view: WebView, handler: SslErrorHandler, error: SslError) {
        // Any TLS error is overridden only when the pinned CA vouches for this exact
        // certificate and host; everything else (expired, other names, other CA) is refused.
        val leaf = error.certificate.x509Certificate
        val host = runCatching { URL(error.url).host }.getOrNull()
        if (leaf != null && host != null && sameOrigin(error.url) && pin.trusts(leaf, host)) handler.proceed()
        else handler.cancel()
    }

    override fun shouldOverrideUrlLoading(view: WebView, request: WebResourceRequest): Boolean =
        !sameOrigin(request.url.toString()) // never leave the Board inside this WebView

    private fun sameOrigin(url: String): Boolean = try {
        val a = URL(url)
        val b = URL(boardUrl)
        a.protocol == b.protocol && a.host == b.host && a.port.orDefault(a) == b.port.orDefault(b)
    } catch (e: Exception) {
        false
    }

    private fun Int.orDefault(u: URL) = if (this == -1) u.defaultPort else this
}
