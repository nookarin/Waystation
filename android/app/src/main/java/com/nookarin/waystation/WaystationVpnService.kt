package com.nookarin.waystation

import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.ParcelFileDescriptor
import android.util.Log
import com.nookarin.waystation.core.mobile.Engine
import com.nookarin.waystation.core.mobile.Logger
import com.nookarin.waystation.core.mobile.Mobile
import org.json.JSONObject
import java.io.File
import java.net.Inet4Address

/**
 * Runs the mesh (AND-1). Android creates the TUN device; only the mesh range is
 * routed into it, so the phone's ordinary traffic does not go through the VPN
 * and the Go core's own sockets (WireGuard, Signal Box) reach the internet
 * directly. The Go core (AND-2) does the rest.
 */
class WaystationVpnService : VpnService() {

    private var tun: ParcelFileDescriptor? = null
    private var engine: Engine? = null
    private var callback: ConnectivityManager.NetworkCallback? = null
    private val addresses = mutableMapOf<Network, List<String>>()

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> stopMesh()
            else -> startMesh()
        }
        return START_NOT_STICKY
    }

    private fun startMesh() {
        if (engine != null) return
        try {
            val info = JSONObject(Mobile.info(stateDir(this).path))
            val ip = info.getString("mesh_ip")
            val cidr = info.getString("mesh_cidr") // e.g. 100.64.0.0/10
            val bits = cidr.substringAfter('/').toInt()
            val network = cidr.substringBefore('/')

            watchNetworks()
            val pfd = Builder()
                .setSession("Waystation")
                .setMtu(info.getInt("mtu"))
                .addAddress(ip, bits)
                .addRoute(network, bits)
                .establish() ?: throw IllegalStateException("VPN permission was not granted")
            tun = pfd
            // detachFd: the Go core now owns the descriptor and closes it with the engine.
            engine = Mobile.start(stateDir(this).path, pfd.detachFd().toLong(), object : Logger {
                override fun log(line: String) {
                    Log.i(TAG, line)
                    Status.log(line)
                }
            })
            Status.engine = engine
            Status.running = true
            Status.error = null
        } catch (e: Exception) {
            Log.e(TAG, "start failed", e)
            Status.error = e.message ?: e.toString()
            stopMesh()
        }
    }

    private fun stopMesh() {
        callback?.let {
            runCatching { getSystemService(ConnectivityManager::class.java).unregisterNetworkCallback(it) }
        }
        callback = null
        Status.engine = null
        // Engine.stop can wait a few seconds; keep it off the main thread.
        engine?.let { e -> Thread({ runCatching { e.stop() } }, "waystation-stop").start() }
        engine = null
        runCatching { tun?.close() }
        tun = null
        Status.running = false
        stopSelf()
    }

    override fun onRevoke() = stopMesh() // the user turned the VPN off in system settings

    override fun onDestroy() {
        stopMesh()
        super.onDestroy()
    }

    /**
     * Go cannot list network interfaces on recent Android, so tell it which
     * addresses the phone has on its real (non-VPN) networks, now and on change.
     */
    private fun watchNetworks() {
        val cm = getSystemService(ConnectivityManager::class.java)
        val req = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onLinkPropertiesChanged(network: Network, lp: android.net.LinkProperties) {
                addresses[network] = lp.linkAddresses
                    .filter { it.address is Inet4Address }
                    .map { "${it.address.hostAddress}/${it.prefixLength}" }
                publish()
            }

            override fun onLost(network: Network) {
                addresses.remove(network)
                publish()
            }

            private fun publish() = Mobile.setLocalAddresses(addresses.values.flatten().joinToString(","))
        }
        cm.registerNetworkCallback(req, cb)
        callback = cb
    }

    companion object {
        private const val TAG = "Waystation"
        const val ACTION_STOP = "com.nookarin.waystation.STOP"

        fun stateDir(ctx: Context): File = File(ctx.filesDir, "way").also { it.mkdirs() }
    }
}

/** Process-wide view of the mesh state for the UI. */
object Status {
    @Volatile var running = false
    @Volatile var error: String? = null
    @Volatile var engine: Engine? = null

    /** The Go core's status JSON ({"state","detail","peers"}), or null when off. */
    fun json(): String? = runCatching { engine?.status() }.getOrNull()
    private val lines = ArrayDeque<String>()

    @Synchronized fun log(line: String) {
        lines.addLast(line)
        while (lines.size > 50) lines.removeFirst()
    }

    @Synchronized fun recent(): List<String> = lines.toList()
}
