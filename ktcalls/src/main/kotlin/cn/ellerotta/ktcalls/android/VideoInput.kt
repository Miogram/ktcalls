package cn.ellerotta.ktcalls.android

import android.graphics.SurfaceTexture
import android.opengl.EGL14
import android.opengl.EGLConfig
import android.opengl.EGLContext
import android.opengl.EGLDisplay
import android.opengl.EGLExt
import android.opengl.EGLSurface
import android.opengl.GLES11Ext
import android.opengl.GLES20
import android.opengl.Matrix
import android.os.Handler
import android.os.HandlerThread
import android.os.SystemClock
import android.view.Surface
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.FloatBuffer
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

/**
 * the camera's way into a call's video encoder: the camera draws into [surface] (a `SurfaceTexture` of the capture
 * size), and each frame is drawn on this input's own gl thread into the encoder's input surface while one is attached,
 * at most [MAX_FPS] a second. the rotation and the front camera's mirror the platform puts into the texture's transform
 * are undone, as webrtc's camera2 session does, so frames go out in the sensor's orientation with the rotation that
 * shows them upright ([frameRotation]) in the video orientation extension. stays for the whole time the camera is on;
 * [release] once it is off
 */
class VideoInput(width: Int, height: Int) {
    private val thread = HandlerThread("ktcalls-video-input").apply { start() }
    private val handler = Handler(thread.looper)
    private lateinit var display: EGLDisplay
    private lateinit var context: EGLContext
    private lateinit var config: EGLConfig
    private lateinit var idle: EGLSurface
    private lateinit var texture: SurfaceTexture
    private var program = 0
    private var textureId = 0
    private var target: EGLSurface? = null
    private var targetWidth = 0
    private var targetHeight = 0
    private var lastFrameNs = 0L
    private val transform = FloatArray(16)
    private val adjust = FloatArray(16)
    private val matrix = FloatArray(16)

    @Volatile private var released = false
    @Volatile private var sensorOrientation = 0
    @Volatile private var front = false

    /** the device's rotation in degrees (the display's, 0, 90, 180 or 270), for the frames' upright rotation */
    @Volatile var deviceRotation = 0

    /** what the camera draws into */
    val surface: Surface

    /** the capture size the camera draws at */
    @Volatile var width = width
        private set

    @Volatile var height = height
        private set

    /** the clockwise rotation in degrees that shows the frames upright, as webrtc's camera sessions work it out */
    val frameRotation: Int
        get() = (sensorOrientation + if (front) deviceRotation else 360 - deviceRotation) % 360

    init {
        onGl { setUp(width, height) }
        surface = Surface(texture)
    }

    /** the camera now drawing: its sensor's orientation and whether it faces the user */
    fun setCamera(sensorOrientation: Int, front: Boolean) {
        this.sensorOrientation = sensorOrientation
        this.front = front
    }

    /** a camera drawing at another capture size */
    fun setSize(width: Int, height: Int) = onGl {
        this.width = width
        this.height = height
        texture.setDefaultBufferSize(width, height)
    }

    /** stops drawing into the encoder and frees the gl thread; the camera must be done with [surface] first */
    fun release() {
        onGl {
            detachTarget()
            GLES20.glDeleteProgram(program)
            GLES20.glDeleteTextures(1, intArrayOf(textureId), 0)
            texture.release()
            EGL14.eglDestroySurface(display, idle)
            EGL14.eglMakeCurrent(display, EGL14.EGL_NO_SURFACE, EGL14.EGL_NO_SURFACE, EGL14.EGL_NO_CONTEXT)
            EGL14.eglDestroyContext(display, context)
            EGL14.eglTerminate(display)
        }
        released = true
        surface.release()
        thread.quitSafely()
    }

    /** frames go into [encoderSurface], [width] by [height], from the next one on */
    internal fun attach(encoderSurface: Surface, width: Int, height: Int) = onGl {
        detachTarget()
        target = EGL14.eglCreateWindowSurface(display, config, encoderSurface, intArrayOf(EGL14.EGL_NONE), 0)
        targetWidth = width
        targetHeight = height
    }

    /** no more frames into the encoder's surface, once this returns */
    internal fun detach() = onGl { detachTarget() }

    private fun detachTarget() {
        val surface = target ?: return
        EGL14.eglMakeCurrent(display, idle, idle, context)
        EGL14.eglDestroySurface(display, surface)
        target = null
    }

    // runs [block] on the gl thread and waits for it; nothing once released (an encoder letting go after the camera)
    private fun onGl(block: () -> Unit) {
        if (released) return
        if (Thread.currentThread() === thread) return block()
        val done = CountDownLatch(1)
        var error: Throwable? = null
        handler.post {
            try {
                block()
            } catch (e: Throwable) {
                error = e
            } finally {
                done.countDown()
            }
        }
        done.await(WAIT_SECONDS, TimeUnit.SECONDS)
        error?.let { throw it }
    }

    private fun setUp(width: Int, height: Int) {
        display = EGL14.eglGetDisplay(EGL14.EGL_DEFAULT_DISPLAY)
        val version = IntArray(2)
        check(EGL14.eglInitialize(display, version, 0, version, 1)) { "eglInitialize" }
        val attributes = intArrayOf(
            EGL14.EGL_RED_SIZE, 8, EGL14.EGL_GREEN_SIZE, 8, EGL14.EGL_BLUE_SIZE, 8, EGL14.EGL_ALPHA_SIZE, 8,
            EGL14.EGL_RENDERABLE_TYPE, EGL14.EGL_OPENGL_ES2_BIT,
            EGL14.EGL_SURFACE_TYPE, EGL14.EGL_WINDOW_BIT or EGL14.EGL_PBUFFER_BIT,
            EGL_RECORDABLE_ANDROID, 1,
            EGL14.EGL_NONE,
        )
        val configs = arrayOfNulls<EGLConfig>(1)
        val count = IntArray(1)
        check(EGL14.eglChooseConfig(display, attributes, 0, configs, 0, 1, count, 0) && count[0] > 0) { "eglChooseConfig" }
        config = configs[0]!!
        context = EGL14.eglCreateContext(display, config, EGL14.EGL_NO_CONTEXT, intArrayOf(EGL14.EGL_CONTEXT_CLIENT_VERSION, 2, EGL14.EGL_NONE), 0)
        idle = EGL14.eglCreatePbufferSurface(display, config, intArrayOf(EGL14.EGL_WIDTH, 1, EGL14.EGL_HEIGHT, 1, EGL14.EGL_NONE), 0)
        EGL14.eglMakeCurrent(display, idle, idle, context)
        program = program(VERTEX, FRAGMENT)
        val ids = IntArray(1)
        GLES20.glGenTextures(1, ids, 0)
        textureId = ids[0]
        GLES20.glBindTexture(GLES11Ext.GL_TEXTURE_EXTERNAL_OES, textureId)
        GLES20.glTexParameteri(GLES11Ext.GL_TEXTURE_EXTERNAL_OES, GLES20.GL_TEXTURE_MIN_FILTER, GLES20.GL_LINEAR)
        GLES20.glTexParameteri(GLES11Ext.GL_TEXTURE_EXTERNAL_OES, GLES20.GL_TEXTURE_MAG_FILTER, GLES20.GL_LINEAR)
        GLES20.glTexParameteri(GLES11Ext.GL_TEXTURE_EXTERNAL_OES, GLES20.GL_TEXTURE_WRAP_S, GLES20.GL_CLAMP_TO_EDGE)
        GLES20.glTexParameteri(GLES11Ext.GL_TEXTURE_EXTERNAL_OES, GLES20.GL_TEXTURE_WRAP_T, GLES20.GL_CLAMP_TO_EDGE)
        texture = SurfaceTexture(textureId)
        texture.setDefaultBufferSize(width, height)
        texture.setOnFrameAvailableListener({ onFrame() }, handler)
    }

    private fun onFrame() {
        val surface = target
        EGL14.eglMakeCurrent(display, surface ?: idle, surface ?: idle, context)
        texture.updateTexImage()
        if (surface == null) return
        val now = SystemClock.elapsedRealtimeNanos()
        if (now - lastFrameNs < MIN_FRAME_GAP_NS) return
        lastFrameNs = now
        texture.getTransformMatrix(transform)
        Matrix.setIdentityM(adjust, 0)
        Matrix.translateM(adjust, 0, 0.5f, 0.5f, 0f)
        if (front) Matrix.scaleM(adjust, 0, -1f, 1f, 1f)
        Matrix.rotateM(adjust, 0, -sensorOrientation.toFloat(), 0f, 0f, 1f)
        Matrix.translateM(adjust, 0, -0.5f, -0.5f, 0f)
        Matrix.multiplyMM(matrix, 0, transform, 0, adjust, 0)
        GLES20.glViewport(0, 0, targetWidth, targetHeight)
        GLES20.glUseProgram(program)
        GLES20.glActiveTexture(GLES20.GL_TEXTURE0)
        GLES20.glBindTexture(GLES11Ext.GL_TEXTURE_EXTERNAL_OES, textureId)
        GLES20.glUniformMatrix4fv(GLES20.glGetUniformLocation(program, "uTexMatrix"), 1, false, matrix, 0)
        val position = GLES20.glGetAttribLocation(program, "aPosition")
        val coordinate = GLES20.glGetAttribLocation(program, "aTexCoord")
        GLES20.glEnableVertexAttribArray(position)
        GLES20.glVertexAttribPointer(position, 2, GLES20.GL_FLOAT, false, 0, QUAD)
        GLES20.glEnableVertexAttribArray(coordinate)
        GLES20.glVertexAttribPointer(coordinate, 2, GLES20.GL_FLOAT, false, 0, TEXTURE)
        GLES20.glDrawArrays(GLES20.GL_TRIANGLE_STRIP, 0, 4)
        EGLExt.eglPresentationTimeANDROID(display, surface, now)
        EGL14.eglSwapBuffers(display, surface)
    }

    private fun program(vertex: String, fragment: String): Int {
        fun shader(type: Int, source: String) = GLES20.glCreateShader(type).also {
            GLES20.glShaderSource(it, source)
            GLES20.glCompileShader(it)
        }
        return GLES20.glCreateProgram().also {
            GLES20.glAttachShader(it, shader(GLES20.GL_VERTEX_SHADER, vertex))
            GLES20.glAttachShader(it, shader(GLES20.GL_FRAGMENT_SHADER, fragment))
            GLES20.glLinkProgram(it)
        }
    }

    private companion object {
        const val EGL_RECORDABLE_ANDROID = 0x3142
        const val MAX_FPS = 30
        const val MIN_FRAME_GAP_NS = 1_000_000_000L / MAX_FPS - 3_000_000L
        const val WAIT_SECONDS = 3L

        const val VERTEX = """
            attribute vec4 aPosition;
            attribute vec4 aTexCoord;
            uniform mat4 uTexMatrix;
            varying vec2 vTexCoord;
            void main() {
                gl_Position = aPosition;
                vTexCoord = (uTexMatrix * aTexCoord).xy;
            }
        """

        const val FRAGMENT = """
            #extension GL_OES_EGL_image_external : require
            precision mediump float;
            varying vec2 vTexCoord;
            uniform samplerExternalOES sTexture;
            void main() {
                gl_FragColor = texture2D(sTexture, vTexCoord);
            }
        """

        val QUAD: FloatBuffer = floats(-1f, -1f, 1f, -1f, -1f, 1f, 1f, 1f)
        val TEXTURE: FloatBuffer = floats(0f, 0f, 1f, 0f, 0f, 1f, 1f, 1f)

        fun floats(vararg values: Float): FloatBuffer =
            ByteBuffer.allocateDirect(values.size * 4).order(ByteOrder.nativeOrder()).asFloatBuffer().apply {
                put(values)
                position(0)
            }
    }
}
