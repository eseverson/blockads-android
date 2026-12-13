package app.pwhs.blockads.ui.settings.component

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.height
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Info
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import app.pwhs.blockads.R

@Composable
fun InformationSection(
    onNavigateToAbout: () -> Unit,
    modifier: Modifier = Modifier
) {
    Column(modifier = modifier) {
        SectionHeader(
            title = stringResource(R.string.settings_category_info),
            description = stringResource(R.string.settings_category_info_desc)
        )
        Spacer(modifier = Modifier.height(10.dp))
        SettingsCard {
            SettingItem(
                icon = Icons.Default.Info,
                iconTint = Color(0xFF64748B),
                title = stringResource(R.string.settings_about),
                desc = stringResource(R.string.settings_about_desc),
                onClick = onNavigateToAbout
            )
        }
    }
}
