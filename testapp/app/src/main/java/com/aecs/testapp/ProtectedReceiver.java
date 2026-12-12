package com.aecs.testapp;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;

public class ProtectedReceiver extends BroadcastReceiver {
    @Override
    public void onReceive(Context context, Intent intent) {
        context.getSharedPreferences("protected", Context.MODE_PRIVATE).edit()
                .putString("value", intent.getStringExtra("value")).commit();
    }
}
