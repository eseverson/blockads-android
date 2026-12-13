package app.pwhs.blockads.utils

import java.io.File

/**
 * Passive root detection, used only to decide whether root features are shown.
 *
 * Unlike [app.pwhs.blockads.service.IptablesManager.isRootAvailable], this never runs `su`, so it never
 * pops the Magisk/KernelSU grant prompt. It reports a device as rooted when the app already holds root,
 * or when an `su` binary is visible on the PATH or in a well-known location. KernelSU only exposes `su`
 * to apps it has granted, so on KernelSU the root features appear once BlockAds is allowed in its manager.
 */
object RootDetector {
    private val WELL_KNOWN_DIRS = listOf(
        "/system/bin", "/system/xbin", "/sbin", "/su/bin", "/system/sbin", "/vendor/bin", "/debug_ramdisk",
    )

    fun isDeviceRooted(): Boolean = isDeviceRooted(
        pathEnv = System.getenv("PATH"),
        fileExists = { File(it).exists() },
        appGrantedRoot = { runCatching { LibsuRootShell.isAppGrantedRoot() }.getOrNull() },
    )

    internal fun isDeviceRooted(
        pathEnv: String?,
        fileExists: (String) -> Boolean,
        appGrantedRoot: () -> Boolean?,
    ): Boolean {
        if (appGrantedRoot() == true) return true
        val dirs = pathEnv.orEmpty().split(':').filter { it.isNotBlank() } + WELL_KNOWN_DIRS
        return dirs.distinct().any { fileExists("${it.trimEnd('/')}/su") }
    }
}
