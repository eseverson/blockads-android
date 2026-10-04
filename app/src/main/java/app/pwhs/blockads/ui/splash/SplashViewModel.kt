package app.pwhs.blockads.ui.splash

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import app.pwhs.blockads.data.datastore.AppPreferences
import kotlinx.coroutines.delay
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.receiveAsFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch

class SplashViewModel(
    val appPrefs: AppPreferences
) : ViewModel() {

    private val _events = Channel<SplashEvent>(Channel.BUFFERED)
    val events: Flow<SplashEvent> = _events.receiveAsFlow()

    init {
        // Observe onboarding completion status
        viewModelScope.launch {
            val onboardingCompleted = appPrefs.onboardingCompleted.first()
            delay(500)
            if (onboardingCompleted) {
                _events.send(SplashEvent.Home)
            } else {
                _events.send(SplashEvent.Onboarding)
            }
        }
    }
}