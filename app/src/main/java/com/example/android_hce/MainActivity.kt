package com.example.android_hce

import android.graphics.Bitmap
import android.os.Bundle
import android.widget.ImageView
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch

class MainActivity : AppCompatActivity() {
    private lateinit var qrView : ImageView

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)

        qrView = findViewById(R.id.qrView)

        lifecycleScope.launch{
            repeatOnLifecycle(Lifecycle.State.STARTED){
                while(isActive){
                    val bmp: Bitmap = generateQrBitmap()

                    qrView.setImageBitmap(bmp)

                    val waitMs = getNextInterval(1)
                    delay(waitMs)
                }
            }
        }
    }


    override fun onResume() {
        super.onResume()
    }
}