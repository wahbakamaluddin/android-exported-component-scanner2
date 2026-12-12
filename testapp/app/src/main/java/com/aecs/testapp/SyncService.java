package com.aecs.testapp;

import android.app.Service;
import android.content.Intent;
import android.os.IBinder;
import android.util.Log;
import java.io.FileOutputStream;
import java.io.IOException;

public class SyncService extends Service {
    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        try (FileOutputStream out = openFileOutput("sync.txt", MODE_PRIVATE)) {
            out.write(String.valueOf(System.currentTimeMillis()).getBytes());
        } catch (IOException e) {
            Log.e("SyncService", "write failed", e);
        }
        stopSelf(startId);
        return START_NOT_STICKY;
    }

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }
}
