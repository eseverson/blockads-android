package app.pwhs.blockads.ui.browser.util

private val LOCAL_HOST_INPUT = Regex("""^(localhost|[A-Za-z0-9-]+:\d{1,5})([/?#]\S*)?$""", RegexOption.IGNORE_CASE)

/** Dotless hosts the omnibox should open, not search: `localhost` or `host:port`. */
fun isLocalHostInput(input: String): Boolean = LOCAL_HOST_INPUT.matches(input)
