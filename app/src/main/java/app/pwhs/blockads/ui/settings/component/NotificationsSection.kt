package app.pwhs.blockads.ui.settings.component

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.height
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import app.pwhs.blockads.R

@Composable
fun NotificationsSection(
    milestoneNotificationsEnabled: Boolean,
    onSetMilestoneNotificationsEnabled: (Boolean) -> Unit,
    modifier: Modifier = Modifier
) {
    Column(modifier = modifier) {
        SectionHeader(
            title = stringResource(R.string.settings_category_notifications),
            description = stringResource(R.string.settings_category_notifications_desc)
        )
        Spacer(modifier = Modifier.height(10.dp))
        SettingsCard {
            Column {
                SettingsToggleItem(
                    iconPainter = painterResource(R.drawable.ic_settings_milestone),
                    iconTint = Color(0xFFF59E0B),
                    title = stringResource(R.string.settings_milestone_notifications),
                    subtitle = stringResource(R.string.settings_milestone_notifications_desc),
                    isChecked = milestoneNotificationsEnabled,
                    onCheckedChange = onSetMilestoneNotificationsEnabled
                )
            }
        }
    }
}
