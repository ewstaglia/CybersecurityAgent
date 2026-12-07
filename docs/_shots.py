"""用 Edge 无头 + CDP 抓取界面截图，供使用手册使用。

运行（需要沙箱外权限，因为 Edge 要给自己建沙箱目录）：
    SHOT_URL=http://127.0.0.1:8781/ python docs/_shots.py
"""
import base64
import json
import os
import shutil
import subprocess
import time
import urllib.request

from websocket import create_connection

EDGE = r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PROF = os.path.join(ROOT, ".tmp", "edgeprof-shot")
OUT = os.environ.get("SHOT_OUT") or os.path.join(ROOT, "docs", "images")
URL = os.environ.get("SHOT_URL") or "http://127.0.0.1:8771/"
PORT = 9333

_id = 0


def cmd(ws, method, **params):
    global _id
    _id += 1
    ws.send(json.dumps({"id": _id, "method": method, "params": params}))
    while True:
        msg = json.loads(ws.recv())
        if msg.get("id") == _id:
            if "error" in msg:
                raise RuntimeError(msg["error"])
            return msg.get("result", {})


def js(ws, expr):
    r = cmd(ws, "Runtime.evaluate", expression=expr, returnByValue=True)
    return r.get("result", {}).get("value")


def shot(ws, name):
    data = cmd(ws, "Page.captureScreenshot", format="png")["data"]
    path = os.path.join(OUT, name)
    with open(path, "wb") as f:
        f.write(base64.b64decode(data))
    print("saved", name, os.path.getsize(path) // 1024, "KB")


def wait_ready(ws, timeout=20):
    end = time.time() + timeout
    while time.time() < end:
        if js(ws, "document.readyState") == "complete":
            return True
        time.sleep(0.2)
    return False


def thread_text(ws):
    return js(ws, "document.getElementById('thread').innerText") or ""


def wait_answer(ws, min_len=30, timeout=90):
    last, stable, end = "", 0, time.time() + timeout
    while time.time() < end:
        t = thread_text(ws)
        if t and t == last and len(t) > min_len:
            stable += 1
            if stable >= 4:
                return t
        else:
            stable = 0
        last = t
        time.sleep(0.7)
    return last


def main():
    shutil.rmtree(PROF, ignore_errors=True)
    os.makedirs(OUT, exist_ok=True)
    proc = subprocess.Popen(
        [EDGE, "--headless=new", "--disable-gpu", "--no-first-run",
         "--no-default-browser-check", "--hide-scrollbars",
         "--window-size=1280,860", f"--user-data-dir={PROF}",
         f"--remote-debugging-port={PORT}", "about:blank"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        end = time.time() + 30
        ws_url = None
        while time.time() < end and not ws_url:
            try:
                targets = json.load(urllib.request.urlopen(
                    f"http://127.0.0.1:{PORT}/json", timeout=2))
                pages = [t for t in targets if t.get("type") == "page"]
                if pages:
                    ws_url = pages[0]["webSocketDebuggerUrl"]
            except Exception:
                time.sleep(0.3)
        if not ws_url:
            raise SystemExit("Edge 调试端口没起来")
        ws = create_connection(ws_url, timeout=60)
        cmd(ws, "Page.enable")
        cmd(ws, "Emulation.setDeviceMetricsOverride", width=1280, height=860,
            deviceScaleFactor=2, mobile=False)

        # 1 首页空态
        cmd(ws, "Page.navigate", url=URL)
        wait_ready(ws)
        time.sleep(1.2)

        if os.environ.get("SHOT_MODE") == "settings":
            js(ws, "document.getElementById('btnSettings').click()")
            time.sleep(0.8)
            shot(ws, "05-设置.png")
            ws.close()
            return

        shot(ws, "01-首页.png")

        # 2 模块面板
        js(ws, "document.getElementById('btnModules').click()")
        time.sleep(1.0)
        shot(ws, "02-模块面板.png")
        js(ws, "document.getElementById('modX').click()")
        time.sleep(0.4)

        # 3 真实对话（工具调用 + 表格）
        js(ws, "document.getElementById('input').value='查一下数据库服务器的台账，最多 10 台';"
              "document.getElementById('input').dispatchEvent(new Event('input',{bubbles:true}))")
        js(ws, "document.getElementById('send').click()")
        text = wait_answer(ws, timeout=90)
        print("answer chars:", len(text))
        js(ws, "document.getElementById('main').scrollTop=0")
        time.sleep(0.3)
        shot(ws, "03-对话结果.png")

        # 4 附件小标签
        js(ws, "attach={id:'demo01',name:'凭证清单.xlsx',rows:12,usable:12,"
              "columns:['IP地址','用户名','密码','认证方式']};renderAttach();")
        time.sleep(0.5)
        shot(ws, "04-附件标签.png")

        # 5 设置（换成示例 Key，避免暴露真实 Key 尾号）
        js(ws, "fetch('/api/config',{method:'POST',headers:{'Content-Type':'application/json'},"
              "body:JSON.stringify({base_url:'https://api.deepseek.com/v1',"
              "model:'deepseek-chat',api_key:'sk-demo-0123456789'})})")
        time.sleep(1.2)
        js(ws, "document.getElementById('btnSettings').click()")
        time.sleep(0.8)
        shot(ws, "05-设置.png")

        ws.close()
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except Exception:
            proc.kill()


if __name__ == "__main__":
    main()
