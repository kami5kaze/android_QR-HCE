package com.example.android_hce;

import android.nfc.NdefMessage;
import android.nfc.NdefRecord;
import android.nfc.cardemulation.HostApduService;
import android.nfc.tech.Ndef;
import android.os.Build;
import android.os.Bundle;
import android.util.Log;

import androidx.annotation.NonNull;
import androidx.annotation.RequiresApi;

import java.util.Arrays;
import java.util.Random;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;



public class ApduService extends HostApduService {

    /* ───────── 定数 ───────── */
    private static final String TAG = "ApduService";

    private static final  Random random = new Random();

    private volatile boolean handledThisSession = false;
    private byte[] cachedSelectResponse = null;
    // 返却ステータス
    private static final byte[] SW_INS_NOT_SUPPORTED = {(byte) 0x6D, 0x00};

    private static final byte[] SAMPLE_AID = hex("F0023140005890");

    /* ───────── Ndefデータに関する変数宣言 ───────── */
    // NDEFのデータ
    private static final NdefRecord uriRecord = NdefRecord.createUri("http://192.168.10.103:8888");

    private static final long TAP_WINDOW_MS = 600;
    private volatile byte[] lastResponse;
    private volatile long lastGenMs;
    /* ─────────　ハッシュ値に関する変数宣言 ───────── */
    private static final String key = "secret_shared_key"; //keystoreで管理推奨

    private static Mac hmacSHA256;
    private static Mac hmacSHA1;
    private static Mac hmacMD5;

    private static SecretKeySpec keySpecSHA256;
    private static SecretKeySpec keySpecSHA1;
    private static SecretKeySpec keySpecMD5;

    private static final String algorithm1 = "HmacSHA256"; //隠すべき
    private static final String algorithm2 = "HmacSHA1"; //隠すべき

    private static final String algorithm3 = "HmacMD5"; //隠すべき
    private static final String doorId = "01"; //隠すべきか否か
    private static final NdefRecord doorIdRecord = NdefRecord.createTextRecord("ja" , doorId);

    /* ───────── Lifecycle ───────── */
    @Override public void onCreate() {
        super.onCreate(); Log.d(TAG, "onCreate");

        try{
            byte[] keyByte = key.getBytes(StandardCharsets.UTF_8);

            keySpecSHA256 = new SecretKeySpec(keyByte, algorithm1);
            keySpecSHA1 = new SecretKeySpec(keyByte, algorithm2);
            keySpecMD5 = new SecretKeySpec(keyByte, algorithm3);

            hmacSHA256 = Mac.getInstance(algorithm1);
            hmacSHA1 = Mac.getInstance(algorithm2);
            hmacMD5  = Mac.getInstance(algorithm3);

        } catch (Exception e){
            Log.d(TAG, "MAC init error" , e);
        }
    }
    @Override public void onDestroy()      { super.onDestroy(); Log.d(TAG, "onDestroy"); }
    @Override public void onDeactivated(int reason) {Log.d(TAG, "onDeactivated実行されました" );}

    /* ───────── APDU ハンドラ ───────── */
    @Override
    public byte[] processCommandApdu(byte[] apdu, Bundle extras) {

        long now = android.os.SystemClock.elapsedRealtime();
        if (lastResponse != null && (now - lastGenMs) < TAP_WINDOW_MS) {
            return lastResponse;
        } else if (apdu != null && apdu.length >= 7   // 5B ヘッダ + 1B Lc + ≥1B AID
                && apdu[0] == 0x00
                && apdu[1] == (byte) 0xA4
                && apdu[2] == 0x04
                && apdu[3] == 0x00) {

            int lc = apdu[4] & 0xFF;
            byte[] aid = Arrays.copyOfRange(apdu, 5, 5 + lc);

            if (Arrays.equals(aid, SAMPLE_AID)) {

                //レコードを作成(timestamp),message(dooridも含める)にしてバイト化
                long timeStamp = System.currentTimeMillis() / 1000L;
                NdefRecord timeRecord =  NdefRecord.createTextRecord("ja" , String.valueOf(timeStamp));
                NdefMessage secureM = new NdefMessage(new NdefRecord[]{doorIdRecord , timeRecord});
                byte[] secureByte = secureM.toByteArray(); //secureByteに戻す
                NdefRecord secureRecord = NdefRecord.createMime("secure/byte" , secureByte);

                byte[] nonce = new byte[8];//プライベートで宣言
                random.nextBytes(nonce);
                NdefRecord nonceRecord = NdefRecord.createMime("secure/nonce", nonce);

                byte[] messageToMac = new byte[secureByte.length + nonce.length];//プライベートで宣言　secureByteに戻す
                System.arraycopy(secureByte, 0 , messageToMac, 0 , secureByte.length); //secureByteに戻す
                System.arraycopy(nonce, 0 , messageToMac, secureByte.length , nonce.length);
                byte[] hmac = cacultateHamac(key.getBytes(StandardCharsets.UTF_8) , messageToMac);
                NdefRecord hmacRecord = NdefRecord.createMime("secure/hmac", hmac);

                NdefMessage lastM = new NdefMessage(new NdefRecord[]{uriRecord, secureRecord , nonceRecord , hmacRecord});
                byte[] lastBytes =  lastM.toByteArray();

                byte[] response = new byte[lastBytes.length +2];//プライベートで宣言

                System.arraycopy(lastBytes,0,response,0,lastBytes.length);

                response[response.length - 2] = (byte) 0x90;
                response[response.length - 1] = (byte) 0x00;
                // データは何も返さずステータスだけ
                Log.d(TAG, "responseByte: " + response.length);
                Log.d(TAG, "nonceBytes : " + Arrays.toString(nonce));
                Log.d(TAG, "hmacBytes " + Arrays.toString(hmac));


                lastResponse = response;
                lastGenMs = now;

                return response;
            }

        }
        return SW_INS_NOT_SUPPORTED;
    }

    /* ───────── Utility ───────── */
    private static byte[] hex(String s) {
        int len = s.length();
        byte[] out = new byte[len / 2];
        for (int i = 0; i < len; i += 2)
            out[i / 2] = (byte) Integer.parseInt(s.substring(i, i + 2), 16);
        return out;
    }

    private static String bytesToHex(byte[] bytes) {
        if (bytes == null) return "null";
        StringBuilder sb = new StringBuilder();
        for (byte b : bytes) sb.append(String.format("%02X ", b));
        return sb.toString().trim();
    }

    private static byte[] cacultateHamac(byte[] key, byte[] message){
        try{


            hmacSHA256.init(keySpecSHA256);
            byte[] sha256 = hmacSHA256.doFinal(message);


            hmacSHA1.init(keySpecSHA1);
            byte[] sha1 = hmacSHA1.doFinal(sha256);


            hmacMD5.init(keySpecMD5);

            return hmacMD5.doFinal(sha1);
        } catch (Exception e) {
            Log.e(TAG, "Hmac error", e);
            return new byte[32];
        }
    }

}