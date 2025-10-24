/*
 * usb-async-tap/usb_async_tap_max.js
 *
 * Copyright (c) 2025 Moshe Tzur
 * Released under the MIT License - see the accompanying LICENSE file.
 *
 * Summary: Frida hook for Android USB Java framework (usb host APIs) — logs control, bulk and async operations.
 * Usage: inject into target app with frida (frida-server or gadget), expect verbose logging.
 * NOTE: Adjust copyright name/year in LICENSE if needed.
 */

(function () {
  function now() { return (new Date()).toISOString(); }
  function hex(arr, max) {
    if (!arr) return "<null>";
    var n = Math.min(arr.length >>> 0, max || 128);
    var out = [];
    for (var i = 0; i < n; i++) {
      var v = arr[i] & 0xff, h = v.toString(16); if (h.length === 1) h = "0"+h;
      out.push(h);
    }
    if ((arr.length >>> 0) > n) out.push("...");
    return out.join(" ");
  }
  function tryAddr(ep) { try { return "0x"+ep.getAddress().toString(16); } catch(_) { return "<no-addr>"; } }
  var lastT = Date.now();
  function mark(tag){ var t = Date.now(), dt=t-lastT; lastT=t; return tag+" dt="+dt+"ms"; }

  function dumpByteBuffer(bb, len) {
    try {
      var cls = bb.getClass();
      // direct?
      try {
        var f = cls.getDeclaredField("address"); f.setAccessible(true);
        var addr = f.getLong(bb);
        if (addr !== 0) {
          var p = ptr(addr);
          var bytes = Memory.readByteArray(p, len);
          var u8 = new Uint8Array(bytes);
          return Array.prototype.slice.call(u8);
        }
      } catch (_) {}
      // heap?
      try {
        var fhb = cls.getDeclaredField("hb"); fhb.setAccessible(true);
        var off = 0; try { var foff = cls.getDeclaredField("offset"); foff.setAccessible(true); off = foff.getInt(bb); } catch(_) {}
        var hb = Java.cast(fhb.get(bb), Java.array('byte', []).__proto__.constructor);
        var out = new Array(len);
        var L = Math.min(len, hb.length - off);
        for (var i=0;i<L;i++) out[i] = (hb[off+i] & 0xff);
        return out;
      } catch (_) {}
      // last resort: duplicate() and get() (won’t show post-fill for IN)
      try {
        var dup = bb.duplicate();
        var jbytes = Java.array('byte', new Array(len).fill(0));
        dup.get(jbytes, 0, len);
        var arr = []; for (var i=0;i<len;i++) arr.push(jbytes[i] & 0xff);
        return arr;
      } catch(_) {}
    } catch (_) {}
    return null;
  }

  if (!Java.available) { console.log("["+now()+"] ERROR: Java VM not available"); return; }

  Java.perform(function () {
    var UsbManager = Java.use('android.hardware.usb.UsbManager');
    var UsbInterface = Java.use('android.hardware.usb.UsbInterface');
    var UsbEndpoint  = Java.use('android.hardware.usb.UsbEndpoint');
    var UsbRequest   = Java.use('android.hardware.usb.UsbRequest');
    var Conn         = Java.use('android.hardware.usb.UsbDeviceConnection');
    var WeakHashMap  = Java.use('java.util.WeakHashMap');
    var mapReqBuf    = WeakHashMap.$new();  // UsbRequest -> [bytes snapshot], only for OUT or pre-IN

    // Open / Close
    try {
      UsbManager.openDevice.overload('android.hardware.usb.UsbDevice').implementation = function (dev) {
        var rv = this.openDevice(dev);
        try { console.log("["+now()+"] "+mark("[OPEN]")+" vid=0x"+dev.getVendorId().toString(16)+" pid=0x"+dev.getProductId().toString(16)); } catch(_){}
        return rv;
      };
      Conn.close.implementation = function(){
        console.log("["+now()+"] "+mark("[CLOSE]"));
        return this.close();
      };
    } catch(e){}

    // Claim / Release
    try {
      Conn.claimInterface.overload('android.hardware.usb.UsbInterface','boolean').implementation = function (intf, force) {
        var id = -1; try { id=intf.getId(); } catch(_){}
        console.log("["+now()+"] "+mark("[CLAIM]")+" if="+id+" force="+force);
        return this.claimInterface(intf, force);
      };
      Conn.releaseInterface.overload('android.hardware.usb.UsbInterface').implementation = function (intf) {
        var id = -1; try { id=intf.getId(); } catch(_){}
        console.log("["+now()+"] "+mark("[RELEASE]")+" if="+id);
        return this.releaseInterface(intf);
      };
    } catch(e){}

    // controlTransfer overloads
    function logCtrl(tag, rt, req, val, idx, len, to, data) {
      var dir = (rt & 0x80) ? "IN" : "OUT";
      var line = "["+now()+"] "+mark(tag)+" rt=0x"+rt.toString(16)+" req=0x"+req.toString(16)+" val=0x"+val.toString(16)+" idx=0x"+idx.toString(16)+" dir="+dir+" len="+len+" to="+to;
      if (data && data.length) line += " data="+hex(data, 96);
      console.log(line);
    }
    try {
      Conn.controlTransfer.overload('int','int','int','int','[B','int','int').implementation = function(rt,req,val,idx,buf,len,to){
        var outArr = null;
        if ((rt & 0x80) === 0 && buf) { // OUT
          try { outArr = Array.prototype.map.call(Java.array('byte', buf), function(x){ return x & 0xff; }); } catch(_){}
        }
        logCtrl("[CTRL pre]", rt,req,val,idx,len,to,outArr);
        var rv = this.controlTransfer(rt,req,val,idx,buf,len,to);
        var inArr = null;
        if ((rt & 0x80) !== 0 && rv>0 && buf) {
          try { inArr = Array.prototype.map.call(Java.array('byte', buf), function(x){ return x & 0xff; }); } catch(_){}
        }
        logCtrl("[CTRL ret] rv="+rv, rt,req,val,idx,len,to,inArr);
        return rv;
      };
    } catch(e){}
    try {
      Conn.controlTransfer.overload('int','int','int','int','int','int').implementation = function(rt,req,val,idx,len,to){
        logCtrl("[CTRL2 pre]", rt,req,val,idx,len,to,null);
        var rv = this.controlTransfer(rt,req,val,idx,len,to);
        logCtrl("[CTRL2 ret] rv="+rv, rt,req,val,idx,len,to,null);
        return rv;
      };
    } catch(e){}

    // bulkTransfer(byte[])
    try {
      Conn.bulkTransfer.overload('android.hardware.usb.UsbEndpoint','[B','int','int').implementation = function (ep, buf, len, to) {
        var addr = tryAddr(ep);
        var dir = (ep.getDirection()===128) ? "IN" : "OUT";
        var dump = null;
        if (dir === "OUT") { try { dump = Array.prototype.map.call(Java.array('byte', buf), x=>x&0xff); } catch(_){} }
        console.log("["+now()+"] "+mark("[BULK_"+dir+"_CALL]")+" ep="+addr+" len="+len+" to="+to+(dump?(" data="+hex(dump,96)):""));
        var rv = this.bulkTransfer(ep, buf, len, to);
        var inDump = null;
        if (dir === "IN" && rv>0) { try { inDump = Array.prototype.map.call(Java.array('byte', buf), x=>x&0xff);} catch(_){} }
        if (dir === "IN" && rv>16 && inDump && inDump.every(x=>x===0)) {
          // squelch giant zero floods
          console.log("["+now()+"] [BULK_IN_RET] ep="+addr+" ret="+rv+" data=<zeros>");
        } else {
          console.log("["+now()+"] [BULK_"+dir+"_RET] ep="+addr+" ret="+rv+(inDump?(" data="+hex(inDump,96)):""));
        }
        return rv;
      };
    } catch(e){}

    // bulkTransfer(ByteBuffer)
    try {
      Conn.bulkTransfer.overload('android.hardware.usb.UsbEndpoint','java.nio.ByteBuffer','int','int').implementation = function (ep, bb, len, to) {
        var addr = tryAddr(ep);
        var dir = (ep.getDirection()===128) ? "IN" : "OUT";
        var dump = dumpByteBuffer(bb, len);
        console.log("["+now()+"] "+mark("[BULK_"+dir+"_BB_CALL]")+" ep="+addr+" len="+len+" to="+to+(dump?(" data="+hex(dump,96)):""));
        var rv = this.bulkTransfer(ep, bb, len, to);
        console.log("["+now()+"] [BULK_"+dir+"_BB_RET] ep="+addr+" ret="+rv);
        return rv;
      };
    } catch(e){}

    // Async queue / wait
    try {
      UsbRequest.queue.overload('android.hardware.usb.UsbEndpoint','java.nio.ByteBuffer','int').implementation = function (ep, bb, len) {
        var addr = tryAddr(ep);
        var dir = (ep.getDirection()===128) ? "IN" : "OUT";
        var snap = dumpByteBuffer(bb, len); // for OUT this is exact; for IN this is pre-fill
        if (dir === "OUT") {
          console.log("["+now()+"] "+mark("[QUEUE_OUT]")+" ep="+addr+" len="+len+(snap?(" data="+hex(snap,96)):""));
        } else {
          console.log("["+now()+"] "+mark("[QUEUE_IN]")+" ep="+addr+" len="+len+" (buffer snapped pre-fill)");
        }
        try { mapReqBuf.put(this, snap); } catch(_) {}
        return this.queue(ep, bb, len);
      };
    } catch(e){}

    try {
      Conn.requestWait.overload().implementation = function () {
        var rv = this.requestWait();
        var info = "null";
        if (rv) {
          try {
            var ep = rv.getEndpoint();
            var addr = tryAddr(ep);
            var dir = (ep.getDirection()===128) ? "IN" : "OUT";
            var snap = null; try { snap = mapReqBuf.get(rv); } catch(_) {}
            info = "ep="+addr+" dir="+dir+(snap?(" data(pre)="+hex(snap,32)):"");
          } catch(_) {}
        }
        console.log("["+now()+"] "+mark("[REQUEST_WAIT]")+" rv="+rv+" "+info);
        return rv;
      };
    } catch(e){}

    console.log("[FRIDA] usb_async_tap_max.js loaded — full async + control + bulk logging");
  });
})();
