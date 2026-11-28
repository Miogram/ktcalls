package cn.ellerotta.ktcalls.android

import android.annotation.SuppressLint
import android.media.AudioAttributes
import android.media.AudioRecord
import android.media.AudioTrack
import android.media.MediaRecorder
import android.media.audiofx.AcousticEchoCanceler
import android.media.audiofx.AutomaticGainControl
import android.media.audiofx.NoiseSuppressor
import android.os.Process
import cn.ellerotta.ktcalls.audio.AudioDevice
import cn.ellerotta.ktcalls.audio.AudioFormat
import android.media.AudioFormat as PlatformFormat

/**
 * the phone's microphone and earpiece or speaker for a call: `AudioRecord` from the voice communication source with
 * the platform's echo canceller, noise suppressor and gain control on its session, `AudioTrack` for voice
 * communication; 48 khz mono, 20 ms frames, each side on its own urgent audio thread. the route (earpiece, speaker,
 * headset) is the app's audio manager's, which puts the phone into communication mode
 */
class AndroidAudioDevice : AudioDevice {
    @Volatile private var running = false
    private var record: AudioRecord? = null
    private var track: AudioTrack? = null
    private val effects = ArrayList<android.media.audiofx.AudioEffect>()
    private var threads = emptyList<Thread>()

    @SuppressLint("MissingPermission")
    override fun start(capture: (ShortArray) -> Unit, playout: () -> ShortArray) {
        if (running) return
        running = true
        val frameBytes = AudioFormat.FRAME_SAMPLES * 2
        val recordBuffer = maxOf(
            AudioRecord.getMinBufferSize(AudioFormat.SAMPLE_RATE, PlatformFormat.CHANNEL_IN_MONO, PlatformFormat.ENCODING_PCM_16BIT),
            4 * frameBytes,
        )
        val recorder = runCatching {
            AudioRecord(
                MediaRecorder.AudioSource.VOICE_COMMUNICATION,
                AudioFormat.SAMPLE_RATE,
                PlatformFormat.CHANNEL_IN_MONO,
                PlatformFormat.ENCODING_PCM_16BIT,
                recordBuffer,
            )
        }.getOrNull()?.takeIf { it.state == AudioRecord.STATE_INITIALIZED }
        record = recorder
        if (recorder != null) {
            val session = recorder.audioSessionId
            if (AcousticEchoCanceler.isAvailable()) AcousticEchoCanceler.create(session)?.let { it.enabled = true; effects += it }
            if (NoiseSuppressor.isAvailable()) NoiseSuppressor.create(session)?.let { it.enabled = true; effects += it }
            if (AutomaticGainControl.isAvailable()) AutomaticGainControl.create(session)?.let { it.enabled = true; effects += it }
        }
        val playBuffer = maxOf(
            AudioTrack.getMinBufferSize(AudioFormat.SAMPLE_RATE, PlatformFormat.CHANNEL_OUT_MONO, PlatformFormat.ENCODING_PCM_16BIT),
            3 * frameBytes,
        )
        val player = runCatching {
            AudioTrack.Builder()
                .setAudioAttributes(
                    AudioAttributes.Builder()
                        .setUsage(AudioAttributes.USAGE_VOICE_COMMUNICATION)
                        .setContentType(AudioAttributes.CONTENT_TYPE_SPEECH)
                        .build(),
                )
                .setAudioFormat(
                    PlatformFormat.Builder()
                        .setSampleRate(AudioFormat.SAMPLE_RATE)
                        .setChannelMask(PlatformFormat.CHANNEL_OUT_MONO)
                        .setEncoding(PlatformFormat.ENCODING_PCM_16BIT)
                        .build(),
                )
                .setTransferMode(AudioTrack.MODE_STREAM)
                .setBufferSizeInBytes(playBuffer)
                .build()
        }.getOrNull()?.takeIf { it.state == AudioTrack.STATE_INITIALIZED }
        track = player
        val capturing = recorder?.let { r ->
            Thread({
                Process.setThreadPriority(Process.THREAD_PRIORITY_URGENT_AUDIO)
                runCatching { r.startRecording() }
                val frame = ShortArray(AudioFormat.FRAME_SAMPLES)
                while (running) {
                    var filled = 0
                    while (filled < frame.size && running) {
                        val n = r.read(frame, filled, frame.size - filled)
                        if (n <= 0) break
                        filled += n
                    }
                    if (filled == frame.size) capture(frame.copyOf())
                }
            }, "ktcalls-capture")
        }
        val playing = player?.let { t ->
            Thread({
                Process.setThreadPriority(Process.THREAD_PRIORITY_URGENT_AUDIO)
                runCatching { t.play() }
                while (running) {
                    val frame = playout()
                    if (frame.isEmpty()) continue
                    // a blocking write paces the loop at the output's rate
                    if (t.write(frame, 0, frame.size, AudioTrack.WRITE_BLOCKING) < 0) break
                }
            }, "ktcalls-playout")
        }
        threads = listOfNotNull(capturing, playing)
        threads.forEach { it.start() }
    }

    override fun stop() {
        running = false
        threads.forEach { runCatching { it.join(500) } }
        threads = emptyList()
        record?.let { runCatching { it.stop() }; it.release() }
        record = null
        track?.let { runCatching { it.stop() }; it.release() }
        track = null
        effects.forEach { runCatching { it.release() } }
        effects.clear()
    }
}
