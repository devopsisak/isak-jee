
package com.isak.macchanger;

import android.app.Activity;
import android.os.Bundle;
import android.content.Intent;
import android.provider.Settings;
import android.graphics.Typeface;
import android.view.Gravity;
import android.view.View;
import android.widget.*;

import java.security.SecureRandom;
import java.util.Locale;

public class MainActivity extends Activity {

    private final SecureRandom random = new SecureRandom();

    private TextView result;
    private EditText macInput;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        layout.setPadding(24, 35, 24, 24);
        layout.setBackgroundColor(0xFFF4F6FA);

        TextView title = new TextView(this);
        title.setText("MAC Changer");
        title.setTextSize(28);
        title.setTypeface(null, Typeface.BOLD);
        title.setGravity(Gravity.CENTER);
        layout.addView(title);

        TextView subtitle = new TextView(this);
        subtitle.setText("Android MAC Management Assistant");
        subtitle.setTextSize(14);
        subtitle.setGravity(Gravity.CENTER);
        subtitle.setPadding(0, 8, 0, 25);
        layout.addView(subtitle);

        macInput = new EditText(this);
        macInput.setSingleLine(true);
        macInput.setHint("02:1A:2B:3C:4D:5E");
        macInput.setTextSize(16);
        layout.addView(macInput);

        Button generate = new Button(this);
        generate.setText("Generate Random MAC");
        layout.addView(generate);

        result = new TextView(this);
        result.setText("Generated MAC will appear here.");
        result.setTextSize(16);
        result.setPadding(0, 20, 0, 20);
        layout.addView(result);

        Button validate = new Button(this);
        validate.setText("Validate MAC");
        layout.addView(validate);

        Button wifiSettings = new Button(this);
        wifiSettings.setText("Open Wi-Fi Settings");
        layout.addView(wifiSettings);

        TextView information = new TextView(this);
        information.setText(
            "\nAndroid MAC Randomization\n\n" +
            "Android 10+ supports randomized MAC addresses " +
            "for Wi-Fi networks.\n\n" +
            "Select your connected Wi-Fi network and look " +
            "for Privacy or MAC address type settings.\n\n" +
            "This app cannot directly overwrite your " +
            "phone's hardware MAC address."
        );

        information.setTextSize(14);
        information.setPadding(0, 20, 0, 0);
        layout.addView(information);

        generate.setOnClickListener(v -> {
            String mac = generateMac();
            macInput.setText(mac);
            result.setText("Generated: " + mac);
        });

        validate.setOnClickListener(v -> {
            String mac = macInput.getText().toString();

            if (isValidMac(mac)) {
                result.setText("Valid MAC address format.");
            } else {
                result.setText("Invalid MAC address format.");
            }
        });

        wifiSettings.setOnClickListener(v -> {
            try {
                Intent intent = new Intent(
                    Settings.ACTION_WIFI_SETTINGS
                );
                startActivity(intent);
            } catch (Exception e) {
                result.setText(
                    "Could not open Wi-Fi settings: " +
                    e.getMessage()
                );
            }
        });

        setContentView(layout);
    }

    private String generateMac() {

        byte[] bytes = new byte[6];
        random.nextBytes(bytes);

        // Locally administered, unicast address.
        bytes[0] = (byte)((bytes[0] & 0xFC) | 0x02);

        return String.format(
            Locale.US,
            "%02X:%02X:%02X:%02X:%02X:%02X",
            bytes[0] & 0xFF,
            bytes[1] & 0xFF,
            bytes[2] & 0xFF,
            bytes[3] & 0xFF,
            bytes[4] & 0xFF,
            bytes[5] & 0xFF
        );
    }

    private boolean isValidMac(String input) {

        return input != null &&
            input.trim().matches(
                "(?i)([0-9a-f]{2}:){5}[0-9a-f]{2}"
            );
    }
}
