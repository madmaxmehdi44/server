import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:shelf/shelf.dart';
import 'package:shelf/shelf_io.dart';
import 'package:shelf_router/shelf_router.dart';
import 'package:shelf_web_socket/shelf_web_socket.dart';
import 'package:crypto/crypto.dart';
import 'package:uuid/uuid.dart';
import 'package:dart_jsonwebtoken/dart_jsonwebtoken.dart';

const jwtSecret =
    String.fromEnvironment('JWT_SECRET', defaultValue: 'CHANGE_ME');
final uuid = Uuid();

// مدل‌ها
class User {
  final String id;
  final String username;
  final String passwordHash;
  final DateTime createdAt;

  User(this.id, this.username, this.passwordHash, this.createdAt);
}

class LocationPoint {
  final double lat;
  final double lng;
  final double? accuracy;
  final DateTime ts;

  LocationPoint(this.lat, this.lng, this.ts, {this.accuracy});
}

// دیتای موقتی در حافظه (برای MVP)
final Map<String, User> usersById = {};
final Map<String, User> usersByUsername = {};
final Map<String, LocationPoint> lastLocationByUserId = {};
final Map<String, WebSocket> socketsByUserId = {};

// ابزار
String hashPassword(String password, String salt) {
  final bytes = utf8.encode('$password::$salt');
  return sha256.convert(bytes).toString();
}

String generateToken(User user) {
  final jwt = JWT({
    'sub': user.id,
    'username': user.username,
    'iat': DateTime.now().millisecondsSinceEpoch ~/ 1000,
  });
  return jwt.sign(SecretKey(jwtSecret), expiresIn: const Duration(days: 7));
}

User? verifyToken(String token) {
  try {
    final jwt = JWT.verify(token, SecretKey(jwtSecret));
    final userId = jwt.payload['sub'] as String?;
    if (userId == null) return null;
    return usersById[userId];
  } catch (_) {
    return null;
  }
}

// ریسپانس‌های کمکی
Response jsonOk(Map<String, dynamic> data) => Response.ok(jsonEncode(data),
    headers: {'content-type': 'application/json'});
Response jsonBad(int code, String message) => Response(code,
    body: jsonEncode({'error': message}),
    headers: {'content-type': 'application/json'});

// Broadcast ساده به همه کاربران (بهبود: گروه/تیم)
void broadcastLocation(String senderUserId, LocationPoint lp) {
  final payload = jsonEncode({
    'type': 'loc',
    'userId': senderUserId,
    'lat': lp.lat,
    'lng': lp.lng,
    'accuracy': lp.accuracy,
    'ts': lp.ts.toIso8601String(),
  });
  socketsByUserId.forEach((uid, ws) {
    if (ws.readyState == WebSocket.open) {
      // می‌تونی اگر خواستی به خود فرستنده هم بفرستی
      ws.add(payload);
    }
  });
}
curl -X POST http://localhost:8080/register ^
  -H "Content-Type: application/json" ^
  -d "{\"username\":\"medi\",\"password\":\"pass123\"}"
void main(List<String> args) async {
  final router = Router();

  // سلامت
  router.get('/health', (Request req) => Response.ok('OK'));

  // ثبت‌نام
  router.post('/register', (Request req) async {
    final body = await req.readAsString();
    final data = jsonDecode(body) as Map<String, dynamic>;
    final username = (data['username'] as String?)?.trim();
    final password = data['password'] as String?;
    if (username == null ||
        username.isEmpty ||
        password == null ||
        password.isEmpty) {
      return jsonBad(400, 'username/password لازم است');
    }
    if (usersByUsername.containsKey(username)) {
      return jsonBad(409, 'نام کاربری موجود است');
    }
    final id = uuid.v4();
    final hash = hashPassword(password, username);
    final user = User(id, username, hash, DateTime.now());
    usersById[id] = user;
    usersByUsername[username] = user;
    final token = generateToken(user);
    return jsonOk({'token': token, 'userId': id, 'username': username});
  });

  // ورود
  router.post('/login', (Request req) async {
    final body = await req.readAsString();
    final data = jsonDecode(body) as Map<String, dynamic>;
    final username = (data['username'] as String?)?.trim();
    final password = data['password'] as String?;
    if (username == null || password == null) {
      return jsonBad(400, 'username/password لازم است');
    }
    final user = usersByUsername[username];
    if (user == null) return jsonBad(401, 'نام کاربری/رمز عبور نادرست');
    final hash = hashPassword(password, username);
    if (hash != user.passwordHash)
      return jsonBad(401, 'نام کاربری/رمز عبور نادرست');
    final token = generateToken(user);
    return jsonOk(
        {'token': token, 'userId': user.id, 'username': user.username});
  });

  // لیست آخرین موقعیت‌ها (REST)
  router.get('/locations', (Request req) {
    final auth = req.headers['authorization'];
    if (auth == null || !auth.startsWith('Bearer '))
      return jsonBad(401, 'توکن لازم است');
    final token = auth.substring(7);
    final user = verifyToken(token);
    if (user == null) return jsonBad(401, 'توکن نامعتبر');

    final list = lastLocationByUserId.entries.map((e) {
      return {
        'userId': e.key,
        'username': usersById[e.key]?.username,
        'lat': e.value.lat,
        'lng': e.value.lng,
        'accuracy': e.value.accuracy,
        'ts': e.value.ts.toIso8601String(),
      };
    }).toList();
    return jsonOk({'items': list});
  });

  // WebSocket برای Real-time
  router.get('/ws', webSocketHandler((WebSocket ws) {
    String? userId;

    // نخستین پیام باید احراز هویت باشد یا توکن در Querystring باشد؟
    // اینجا از توکن در پیام اول استفاده می‌کنیم.
    ws.listen((message) {
      try {
        final data = jsonDecode(message as String) as Map<String, dynamic>;
        final type = data['type'] as String?;
        if (type == 'auth') {
          final token = data['token'] as String?;
          final user = token != null ? verifyToken(token) : null;
          if (user == null) {
            ws.add(jsonEncode({'type': 'error', 'message': 'auth failed'}));
            ws.close(WebSocketStatus.protocolError, 'auth failed');
            return;
          }
          userId = user.id;
          socketsByUserId[userId!] = ws;
          ws.add(jsonEncode({'type': 'auth_ok', 'userId': userId}));
        } else if (type == 'loc') {
          if (userId == null) return;
          final lat = (data['lat'] as num).toDouble();
          final lng = (data['lng'] as num).toDouble();
          final accuracy = (data['accuracy'] as num?)?.toDouble();
          final ts = DateTime.now();
          final lp = LocationPoint(lat, lng, ts, accuracy: accuracy);
          lastLocationByUserId[userId!] = lp;
          broadcastLocation(userId!, lp);
        }
      } catch (e) {
        // پیام نامعتبر
      }
    }, onDone: () {
      if (userId != null) {
        socketsByUserId.remove(userId);
      }
    });
  }));

  final handler =
      const Pipeline().addMiddleware(logRequests()).addHandler(router.call);

  final port = int.tryParse(Platform.environment['PORT'] ?? '8080') ?? 8080;
  final server = await serve(handler, InternetAddress.anyIPv4, port);
  print('Server listening on port ${server.port}');
}
