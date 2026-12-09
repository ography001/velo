package com.velo.app;

import android.os.Bundle;
import com.getcapacitor.BridgeActivity;

public class MainActivity extends BridgeActivity {
    @Override
    public void onCreate(Bundle savedInstanceState) {
        registerPlugin(VeloPlugin.class); // must come before super.onCreate
        super.onCreate(savedInstanceState);
    }
}
