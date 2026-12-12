package com.aecs.testapp;

import android.app.Activity;
import android.os.Bundle;
import android.widget.TextView;

public class ProtectedActivity extends Activity {
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        TextView view = new TextView(this);
        view.setText("protected screen");
        setContentView(view);
    }
}
