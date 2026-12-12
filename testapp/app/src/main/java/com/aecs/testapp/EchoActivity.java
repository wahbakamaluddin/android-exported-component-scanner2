package com.aecs.testapp;

import android.app.Activity;
import android.os.Bundle;
import android.util.Log;
import android.widget.TextView;

public class EchoActivity extends Activity {
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        String msg = getIntent().getStringExtra("msg");
        Log.i("EchoActivity", "msg=" + msg);
        TextView view = new TextView(this);
        view.setText(msg);
        setContentView(view);
    }
}
