# usb-async-tap

A generic **Frida Java hook** for Android’s USB host API (`android.hardware.usb.*`).  
It logs control transfers, bulk transfers, and asynchronous USB requests in real time —  
useful for reverse engineering or debugging USB device communication at the Java layer.

---

## 🧩 Features

- Hooks **UsbManager**, **UsbDeviceConnection**, and **UsbRequest**
- Logs:
  - `controlTransfer()` (all overloads)
  - `bulkTransfer()` (byte[] and ByteBuffer)
  - `queue()` / `requestWait()` for async operations
- Captures both **IN** and **OUT** data with hex dumps
- Detects interface claims, releases, and connection opens/closes
- Works with any app using Android’s USB host APIs

---

## ⚙️ Usage

1. Push or copy `usb_async_tap_max.js` to your device.
2. Run `frida-server` on the device.
3. Inject into the target app:

   ```bash
   frida -U -f com.example.app -l usb_async_tap_max.js --no-pause
   ```

   You’ll see detailed USB logs in the console output.

Optional:  
To restrict logging to a specific vendor/product ID, add a filter in the script (see comments near the top).

---

## ⚠️ Disclaimer

This script is provided **for educational, diagnostic, and interoperability purposes only**.  
It should **not** be used to intercept or modify data from applications you do not own or have permission to test.  
Use responsibly and ensure compliance with applicable laws and license terms of third-party software.

The authors and contributors assume **no liability** for any misuse or damage caused by the use of this software.

---

## 📄 License

This project is licensed under the **MIT License** — see the [LICENSE](LICENSE) file for details.

© 2025 Moshe Tzur
