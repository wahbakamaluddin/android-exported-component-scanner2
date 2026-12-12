package com.aecs.testapp;

import android.app.Activity;
import android.os.Bundle;
import android.widget.TextView;

public class MainActivity extends Activity {
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        getSharedPreferences("session", MODE_PRIVATE).edit().putString("token", "test-token").commit();
        TextView view = new TextView(this);
        view.setText("aecs testapp");
        setContentView(view);
    }
}
