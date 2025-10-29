package com.example.android_hce

import android.graphics.Bitmap
import android.graphics.Color
import android.util.Log
import com.google.zxing.BarcodeFormat
import com.google.zxing.EncodeHintType
import com.google.zxing.qrcode.QRCodeWriter
import com.google.zxing.qrcode.decoder.ErrorCorrectionLevel
import java.security.SecureRandom
import java.util.Base64
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

private const val algorithm1 = "HmacSHA256" //隠すべき

private const val algorithm2 = "HmacSHA1" //隠すべき

private const val algorithm3 = "HmacMD5" //隠すべき



fun hmacCaculate(message: ByteArray): ByteArray? { // timestampとnonceをByte列で渡す
    val key = BuildConfig.HMAC_KEY
    val keyByte = key.toByteArray(Charsets.UTF_8)
    require(key.isNotEmpty()) { "HMAC_KEY is empty" }
    require(message.isNotEmpty()) { "message is empty" }
    try {

        val keySpecAl1 = SecretKeySpec(keyByte, algorithm1)
        val keySpecAl2 = SecretKeySpec(keyByte, algorithm2)
        val keySpecAl3 = SecretKeySpec(keyByte, algorithm3)

        val hmacAl1 = Mac.getInstance(algorithm1) //変数名変更　hmacAl1 他の変数も変更
        val hmacAl2 = Mac.getInstance(algorithm2)
        val hmacAl3 = Mac.getInstance(algorithm3)

        hmacAl1.init(keySpecAl1)
        val al1 = hmacAl1.doFinal(message)

        hmacAl2.init(keySpecAl2)
        val al2 = hmacAl2.doFinal(al1)

        hmacAl3.init(keySpecAl3)
        val al3 = hmacAl3.doFinal(al2)
        return al3
    } catch (e: Exception) {
        Log.e("QR", "hmacCaculate failed: ${e.message}", e)
        return ByteArray(32)
    }
}

fun generateQrBitmap(
    size: Int = 512,
    ecLevel: ErrorCorrectionLevel = ErrorCorrectionLevel.M,
    marginModules: Int = 2 ,
    timeStamp: Long = getTimeStamp(1)
): Bitmap {
    val nonce = randomToken(16)
    val message = "$timeStamp:$nonce" .toByteArray()
    val hmac = hmacCaculate(message)
    val hmacBase64 = Base64.getUrlEncoder().withoutPadding().encodeToString(hmac)

    val payload = BuildConfig.VERIFIER_FRONTEND_URL

    val url = "$payload/home?ts=$timeStamp&nonce=$nonce&hmac=$hmacBase64"

    val hints = mapOf(
        EncodeHintType.CHARACTER_SET to "UTF-8",
        EncodeHintType.ERROR_CORRECTION to ecLevel,
        EncodeHintType.MARGIN to marginModules
    )
    val matrix = QRCodeWriter().encode(url ,BarcodeFormat.QR_CODE,size,size,hints)
    return Bitmap.createBitmap(matrix.width, matrix.height, Bitmap.Config.ARGB_8888).apply {
        for(x in 0 until matrix.width){
            for(y in 0 until matrix.height) {
                setPixel(x , y ,if(matrix[x,y]) Color.BLACK else Color.WHITE)
            }
        }
    }
}

fun randomToken(bytes: Int): String{
    val buf = ByteArray(bytes)
    SecureRandom().nextBytes(buf)
    return Base64.getUrlEncoder().withoutPadding().encodeToString(buf)
}

fun getTimeStamp(interval : Long) : Long {
    val now = System.currentTimeMillis()
    val intervalMs = interval * 60_000L
    return (now / intervalMs) * intervalMs
}

fun getNextInterval(interval : Long ): Long {
    val now = System.currentTimeMillis()
    val intervalMs = interval * 60_000L
    val next = (now / intervalMs + 1) * intervalMs
    return (next - now)
}


