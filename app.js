// VLESS + WebSocket 节点（Back4App Containers 免费层）
// 监听 $PORT（平台注入），TLS 由 Back4App 边缘终止，容器内走明文 HTTP/WS。
// 路径：WS 固定 /vless；GET / 健康检查；GET /sub 返回订阅（域名按请求 Host 动态生成）。

const http = require('http');
const net = require('net');
const dgram = require('dgram');
const crypto = require('crypto');
const WebSocket = require('ws');

// UUID 只从环境变量 VLESS_UUID 取，不写死在代码里，这样代码公开到仓库也不会泄露 UUID。
// 未设置时随机生成一个（仅用于本地测试），部署时务必在平台里设置 VLESS_UUID。
const UUID = process.env.VLESS_UUID || crypto.randomUUID();
const WS_PATH = process.env.VLESS_PATH || '/vless';
const PORT = parseInt(process.env.PORT || '8080', 10);
const NODE_NAME = '直出｜美国 (WS)';

function uuidToBytes(uuid) {
  const hex = uuid.replace(/-/g, '');
  return Buffer.from(hex, 'hex');
}
const UUID_BYTES = uuidToBytes(UUID);

// 解析 VLESS 请求头，返回 null 表示格式非法
function parseHeader(buf) {
  if (buf.length < 18) return null;
  const version = buf[0];
  const uuid = buf.slice(1, 17);
  const addonLen = buf[17];
  let off = 18 + addonLen;
  if (buf.length < off + 1 + 2 + 1) return null;
  const command = buf[off];
  const port = buf.readUInt16BE(off + 1);
  const addrType = buf[off + 3];
  off += 4;
  let address;
  if (addrType === 1) {
    if (buf.length < off + 4) return null;
    address = Array.from(buf.slice(off, off + 4)).join('.');
    off += 4;
  } else if (addrType === 2) {
    if (buf.length < off + 1) return null;
    const len = buf[off];
    off += 1;
    if (buf.length < off + len) return null;
    address = buf.slice(off, off + len).toString('utf8');
    off += len;
  } else if (addrType === 3) {
    if (buf.length < off + 16) return null;
    const raw = buf.slice(off, off + 16);
    const parts = [];
    for (let i = 0; i < 16; i += 2) parts.push(raw.readUInt16BE(i).toString(16));
    address = parts.join(':');
    off += 16;
  } else {
    return null;
  }
  return { version, uuid, command, port, address, addrType, headerLength: off };
}

function buildVlessLink(host) {
  const cleanHost = String(host || '').split(':')[0];
  const params = new URLSearchParams({
    encryption: 'none',
    security: 'tls',
    sni: cleanHost,
    type: 'ws',
    host: cleanHost,
    path: '/vless',
  });
  return `vless://${UUID}@${cleanHost}:443?${params.toString()}#${encodeURIComponent(NODE_NAME)}`;
}

const server = http.createServer((req, res) => {
  const url = new URL(req.url, 'http://localhost');
  if (req.method === 'GET' && url.pathname === '/') {
    res.writeHead(200, { 'Content-Type': 'text/plain' });
    res.end('ok');
    return;
  }
  if (req.method === 'GET' && url.pathname === '/sub') {
    const host = req.headers['x-forwarded-host'] || req.headers.host || '';
    res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end(buildVlessLink(host) + '\n');
    return;
  }
  res.writeHead(404, { 'Content-Type': 'text/plain' });
  res.end('not found');
});

const wss = new WebSocket.Server({ server, path: WS_PATH });

wss.on('connection', (ws) => {
  let headerParsed = false;
  let tcpSocket = null;
  let udpSockets = new Map(); // key: addr:port -> dgram.Socket
  let closed = false;

  const cleanup = () => {
    if (closed) return;
    closed = true;
    try { if (tcpSocket) tcpSocket.destroy(); } catch (e) {}
    for (const s of udpSockets.values()) { try { s.close(); } catch (e) {} }
    udpSockets.clear();
    try { ws.close(); } catch (e) {}
  };
  ws.on('close', cleanup);
  ws.on('error', cleanup);

  const sendUdpPacket = (socket, data, rinfo) => {
    if (closed || ws.readyState !== WebSocket.OPEN) return;
    const len = Buffer.alloc(2);
    len.writeUInt16BE(data.length);
    ws.send(Buffer.concat([len, data]));
  };

  const handleUdpPayload = (buf, targetAddr, targetPort) => {
    let off = 0;
    while (off + 2 <= buf.length) {
      const len = buf.readUInt16BE(off);
      off += 2;
      if (off + len > buf.length) break;
      const data = buf.slice(off, off + len);
      off += len;
      const key = `${targetAddr}:${targetPort}`;
      let sock = udpSockets.get(key);
      if (!sock) {
        sock = dgram.createSocket('udp4');
        sock.on('message', (msg) => sendUdpPacket(sock, msg));
        sock.on('error', () => { try { sock.close(); } catch (e) {} udpSockets.delete(key); });
        udpSockets.set(key, sock);
      }
      sock.send(data, targetPort, targetAddr, () => {});
    }
  };

  ws.on('message', (data) => {
    const buf = Buffer.isBuffer(data) ? data : Buffer.from(data);
    if (closed) return;

    if (!headerParsed) {
      const h = parseHeader(buf);
      if (!h || !h.uuid.equals(UUID_BYTES)) {
        cleanup();
        return;
      }
      headerParsed = true;
      const payload = buf.slice(h.headerLength);

      if (h.command === 0x01) {
        // TCP
        tcpSocket = net.connect(h.port, h.address, () => {
          if (closed) return;
          ws.send(Buffer.from([h.version, 0x00])); // VLESS 响应头
          if (payload.length) tcpSocket.write(payload);
        });
        tcpSocket.on('data', (chunk) => {
          if (!closed && ws.readyState === WebSocket.OPEN) ws.send(chunk);
        });
        tcpSocket.on('error', cleanup);
        tcpSocket.on('close', cleanup);
      } else if (h.command === 0x02) {
        // UDP
        ws.send(Buffer.from([h.version, 0x00]));
        if (payload.length) handleUdpPayload(payload, h.address, h.port);
      } else {
        // MUX (0x03) 等不支持
        cleanup();
      }
      return;
    }

    // 已解析过头部：后续数据直接转发
    if (tcpSocket) {
      tcpSocket.write(buf);
    }
  });
});

server.listen(PORT, '0.0.0.0', () => {
  console.log(`vless-ws listening on ${PORT}, path ${WS_PATH}`);
});
