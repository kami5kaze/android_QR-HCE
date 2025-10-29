package com.example.android_hce

import android.content.Context
import androidx.work.Worker
import androidx.work.WorkerParameters

class MainWorker(context: Context, workerParams: WorkerParameters) :
    Worker(context, workerParams) {
    override fun doWork(): Result {
        //バックグラウンド処理

        return Result.success()
    }
}
