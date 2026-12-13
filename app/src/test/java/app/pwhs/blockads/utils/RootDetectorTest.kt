package app.pwhs.blockads.utils

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class RootDetectorTest {
    private fun rooted(path: String? = "/system/bin:/vendor/bin", files: Set<String> = emptySet(), granted: Boolean? = null) =
        RootDetector.isDeviceRooted(path, { it in files }, { granted })

    @Test
    fun `stock device without su is not rooted`() = assertFalse(rooted())

    @Test
    fun `su on the PATH means rooted`() = assertTrue(rooted(path = "/product/bin:/apex/x/bin/", files = setOf("/apex/x/bin/su")))

    @Test
    fun `su in a well-known dir counts even when PATH is missing`() = assertTrue(rooted(path = null, files = setOf("/system/xbin/su")))

    @Test
    fun `an existing root grant means rooted without any su lookup`() = assertTrue(rooted(granted = true))

    @Test
    fun `a denied or unknown grant falls back to the su lookup`() {
        assertFalse(rooted(granted = false))
        assertTrue(rooted(granted = false, files = setOf("/sbin/su")))
    }
}
