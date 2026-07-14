// =====================================================================
// Train Schedule and Reservation Management System — SINGLE FILE
// One file, no backend, no external server. All data lives in a local
// SQLite database stored on the device itself (via expo-sqlite).
// Paste this whole file as App.js in an Expo project or Expo Snack.
//
// Required packages (add these in Snack via "Add package", or
// `npx expo install` locally):
//   expo-sqlite
//   expo-crypto
// =====================================================================

import React, { useEffect, useState, useCallback } from 'react';
import {
  View,
  Text,
  TextInput,
  Pressable,
  StyleSheet,
  ScrollView,
  FlatList,
  Modal,
  Alert,
  ActivityIndicator,
  KeyboardAvoidingView,
  Platform
} from 'react-native';
import * as SQLite from 'expo-sqlite';
import * as Crypto from 'expo-crypto';

// =====================================================================
// THEME — shared colors/spacing used across every screen
// =====================================================================
const colors = {
  navy: '#0F1A2B',
  navyLight: '#16233A',
  navyCard: '#1B2A42',
  amber: '#F2A93B',
  offWhite: '#F2EFE9',
  textMuted: 'rgba(242,239,233,0.65)',
  border: 'rgba(242,239,233,0.14)',
  alert: '#C4463A',
  success: '#3F8F5F'
};

// =====================================================================
// DATABASE — local SQLite file, created automatically on first run.
// No server, no network connection, no installation required.
// =====================================================================
const db = SQLite.openDatabaseSync('train_reservation.db');

function initDatabase() {
  db.execSync(`
    PRAGMA journal_mode = WAL;
    PRAGMA foreign_keys = ON;

    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      full_name TEXT NOT NULL,
      email TEXT NOT NULL UNIQUE,
      password_hash TEXT NOT NULL,
      password_salt TEXT NOT NULL,
      role TEXT NOT NULL CHECK (role IN ('passenger', 'staff')) DEFAULT 'passenger',
      failed_login_attempts INTEGER NOT NULL DEFAULT 0,
      lock_until TEXT,
      created_at TEXT NOT NULL DEFAULT (datetime('now'))
    );

    CREATE TABLE IF NOT EXISTS schedules (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      train_name TEXT NOT NULL,
      train_number TEXT NOT NULL,
      origin TEXT NOT NULL,
      destination TEXT NOT NULL,
      departure_time TEXT NOT NULL,
      arrival_time TEXT NOT NULL,
      total_seats INTEGER NOT NULL,
      available_seats INTEGER NOT NULL,
      price REAL NOT NULL,
      created_at TEXT NOT NULL DEFAULT (datetime('now'))
    );

    CREATE TABLE IF NOT EXISTS reservations (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL,
      schedule_id INTEGER NOT NULL,
      seats_booked INTEGER NOT NULL,
      total_price REAL NOT NULL,
      status TEXT NOT NULL CHECK (status IN ('confirmed', 'cancelled')) DEFAULT 'confirmed',
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      FOREIGN KEY (user_id) REFERENCES users(id),
      FOREIGN KEY (schedule_id) REFERENCES schedules(id)
    );
  `);

  const { count } = db.getFirstSync('SELECT COUNT(*) AS count FROM schedules');
  if (count === 0) {
    db.withTransactionSync(() => {
      const seed = [
        ['Al-Haramain Express', 'TR-101', 'Riyadh', 'Jeddah', '2026-08-01T08:00', '2026-08-01T12:30', 200, 350.0],
        ['Al-Haramain Express', 'TR-102', 'Jeddah', 'Riyadh', '2026-08-01T14:00', '2026-08-01T18:30', 200, 350.0],
        ['SAR Northern Line', 'TR-201', 'Riyadh', 'Dammam', '2026-08-02T09:00', '2026-08-02T13:00', 150, 220.0]
      ];
      seed.forEach((s) => {
        db.runSync(
          `INSERT INTO schedules
            (train_name, train_number, origin, destination, departure_time, arrival_time, total_seats, available_seats, price)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
          [...s.slice(0, 7), s[6], s[7]]
        );
      });
    });
  }
}

// ---------------------------------------------------------------
// Password hashing (SHA-256 + per-user salt via expo-crypto)
// ---------------------------------------------------------------
function randomSalt(length = 16) {
  const bytes = Crypto.getRandomBytes(length);
  return Array.from(bytes).map((b) => b.toString(16).padStart(2, '0')).join('');
}

async function hashPassword(plain) {
  const salt = randomSalt();
  const hash = await Crypto.digestStringAsync(Crypto.CryptoDigestAlgorithm.SHA256, salt + plain);
  return { hash, salt };
}

async function verifyPassword(plain, salt, expectedHash) {
  const hash = await Crypto.digestStringAsync(Crypto.CryptoDigestAlgorithm.SHA256, salt + plain);
  return hash === expectedHash;
}

const MAX_ATTEMPTS = 5;
const LOCK_MINUTES = 15;
const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

async function registerUser({ full_name, email, password, role }) {
  if (!full_name || !email || !password) throw new Error('Full name, email and password are required.');
  if (!EMAIL_REGEX.test(email)) throw new Error('Please enter a valid email address.');
  if (password.length < 8) throw new Error('Password must be at least 8 characters long.');

  const existing = db.getFirstSync('SELECT id FROM users WHERE email = ?', [email]);
  if (existing) throw new Error('An account with this email already exists.');

  const finalRole = role === 'staff' ? 'staff' : 'passenger';
  const { hash, salt } = await hashPassword(password);
  const result = db.runSync(
    'INSERT INTO users (full_name, email, password_hash, password_salt, role) VALUES (?, ?, ?, ?, ?)',
    [full_name, email, hash, salt, finalRole]
  );
  return { id: result.lastInsertRowId, full_name, email, role: finalRole };
}

async function loginUser({ email, password }) {
  if (!email || !password) throw new Error('Email and password are required.');

  const row = db.getFirstSync('SELECT * FROM users WHERE email = ?', [email]);
  const invalidMsg = 'Invalid email or password.';
  if (!row) throw new Error(invalidMsg);

  if (row.lock_until && new Date(row.lock_until) > new Date()) {
    const minutesLeft = Math.ceil((new Date(row.lock_until) - new Date()) / 60000);
    throw new Error(`Account locked. Try again in ${minutesLeft} minute(s).`);
  }

  const matches = await verifyPassword(password, row.password_salt, row.password_hash);
  if (!matches) {
    const attempts = row.failed_login_attempts + 1;
    if (attempts >= MAX_ATTEMPTS) {
      const lockUntil = new Date(Date.now() + LOCK_MINUTES * 60000).toISOString();
      db.runSync('UPDATE users SET failed_login_attempts = 0, lock_until = ? WHERE id = ?', [lockUntil, row.id]);
      throw new Error(`Too many failed attempts. Locked for ${LOCK_MINUTES} minutes.`);
    }
    db.runSync('UPDATE users SET failed_login_attempts = ? WHERE id = ?', [attempts, row.id]);
    throw new Error(invalidMsg);
  }

  db.runSync('UPDATE users SET failed_login_attempts = 0, lock_until = NULL WHERE id = ?', [row.id]);
  return { id: row.id, full_name: row.full_name, email: row.email, role: row.role };
}

// ---------------------------------------------------------------
// Schedules & reservations queries
// ---------------------------------------------------------------
function searchSchedules({ origin = '', destination = '' } = {}) {
  let query = 'SELECT * FROM schedules WHERE 1 = 1';
  const params = [];
  if (origin) { query += ' AND origin LIKE ?'; params.push(`%${origin}%`); }
  if (destination) { query += ' AND destination LIKE ?'; params.push(`%${destination}%`); }
  query += ' ORDER BY departure_time ASC';
  return db.getAllSync(query, params);
}

function createSchedule(data) {
  const { train_name, train_number, origin, destination, departure_time, arrival_time, total_seats, price } = data;
  if (!train_name || !train_number || !origin || !destination || !departure_time || !arrival_time) {
    throw new Error('All fields are required.');
  }
  if (!(total_seats > 0)) throw new Error('Total seats must be greater than zero.');
  if (!(price > 0)) throw new Error('Price must be greater than zero.');
  if (new Date(arrival_time) <= new Date(departure_time)) throw new Error('Arrival must be after departure.');

  db.runSync(
    `INSERT INTO schedules (train_name, train_number, origin, destination, departure_time, arrival_time, total_seats, available_seats, price)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    [train_name, train_number, origin, destination, departure_time, arrival_time, total_seats, total_seats, price]
  );
}

function updateSchedule(id, data) {
  const existing = db.getFirstSync('SELECT * FROM schedules WHERE id = ?', [id]);
  if (!existing) throw new Error('Schedule not found.');

  let newAvailable = existing.available_seats;
  if (data.total_seats !== existing.total_seats) {
    const booked = existing.total_seats - existing.available_seats;
    if (data.total_seats < booked) throw new Error(`Cannot go below ${booked} already booked.`);
    newAvailable = data.total_seats - booked;
  }

  db.runSync(
    `UPDATE schedules SET train_name=?, train_number=?, origin=?, destination=?, departure_time=?, arrival_time=?, total_seats=?, available_seats=?, price=?
     WHERE id=?`,
    [data.train_name, data.train_number, data.origin, data.destination, data.departure_time, data.arrival_time, data.total_seats, newAvailable, data.price, id]
  );
}

function deleteSchedule(id) {
  db.runSync('DELETE FROM schedules WHERE id = ?', [id]);
}

function bookSeats(userId, scheduleId, seats) {
  let result;
  db.withTransactionSync(() => {
    const schedule = db.getFirstSync('SELECT * FROM schedules WHERE id = ?', [scheduleId]);
    if (!schedule) throw new Error('Schedule not found.');
    if (schedule.available_seats < seats) throw new Error(`Only ${schedule.available_seats} seat(s) available.`);

    const totalPrice = schedule.price * seats;
    const insert = db.runSync(
      `INSERT INTO reservations (user_id, schedule_id, seats_booked, total_price, status) VALUES (?, ?, ?, ?, 'confirmed')`,
      [userId, scheduleId, seats, totalPrice]
    );
    db.runSync('UPDATE schedules SET available_seats = available_seats - ? WHERE id = ?', [seats, scheduleId]);
    result = { id: insert.lastInsertRowId, totalPrice };
  });
  return result;
}

function getMyReservations(userId) {
  return db.getAllSync(
    `SELECT r.*, s.train_name, s.train_number, s.origin, s.destination, s.departure_time
     FROM reservations r JOIN schedules s ON r.schedule_id = s.id
     WHERE r.user_id = ? ORDER BY r.created_at DESC`,
    [userId]
  );
}

function cancelReservation(id, userId, role) {
  db.withTransactionSync(() => {
    const r = db.getFirstSync('SELECT * FROM reservations WHERE id = ?', [id]);
    if (!r) throw new Error('Reservation not found.');
    if (r.status === 'cancelled') throw new Error('Already cancelled.');
    if (r.user_id !== userId && role !== 'staff') throw new Error('Not your reservation.');
    db.runSync("UPDATE reservations SET status = 'cancelled' WHERE id = ?", [id]);
    db.runSync('UPDATE schedules SET available_seats = available_seats + ? WHERE id = ?', [r.seats_booked, r.schedule_id]);
  });
}

function getReports() {
  const occupancy = db.getAllSync(`
    SELECT id, train_name, train_number, origin, destination, total_seats, available_seats,
           (total_seats - available_seats) AS booked,
           ROUND((total_seats - available_seats) * 100.0 / total_seats, 2) AS occupancy_percent
    FROM schedules ORDER BY departure_time ASC
  `);
  const revenue = db.getFirstSync(`
    SELECT COUNT(*) AS count, COALESCE(SUM(total_price), 0) AS total
    FROM reservations WHERE status = 'confirmed'
  `);
  return { occupancy, revenue };
}

function fmt(iso) {
  const d = new Date(iso);
  return d.toLocaleString('en-GB', { day: '2-digit', month: 'short', hour: '2-digit', minute: '2-digit' });
}

// =====================================================================
// SMALL REUSABLE UI PIECES
// =====================================================================
function Button({ title, onPress, variant, disabled, loading }) {
  const secondary = variant === 'secondary';
  const danger = variant === 'danger';
  return (
    <Pressable
      onPress={onPress}
      disabled={disabled || loading}
      style={[
        s.btn,
        secondary && s.btnSecondary,
        danger && s.btnDanger,
        (disabled || loading) && { opacity: 0.5 }
      ]}
    >
      {loading ? (
        <ActivityIndicator color={secondary ? colors.offWhite : colors.navy} />
      ) : (
        <Text style={[s.btnText, (secondary || danger) && { color: colors.offWhite }]}>{title}</Text>
      )}
    </Pressable>
  );
}

function Field({ label, ...props }) {
  return (
    <View style={{ marginBottom: 4 }}>
      {label ? <Text style={s.label}>{label}</Text> : null}
      <TextInput placeholderTextColor="rgba(242,239,233,0.35)" style={s.input} {...props} />
    </View>
  );
}

function Banner({ message, type }) {
  if (!message) return null;
  const ok = type === 'success';
  return (
    <View style={[s.banner, { backgroundColor: ok ? 'rgba(63,143,95,0.15)' : 'rgba(196,70,58,0.15)' }]}>
      <Text style={{ color: ok ? '#7fd9a0' : '#ff8b7c', fontSize: 13.5 }}>{message}</Text>
    </View>
  );
}

function Empty({ text }) {
  return (
    <View style={{ padding: 50, alignItems: 'center' }}>
      <Text style={{ color: colors.textMuted }}>{text}</Text>
    </View>
  );
}

// =====================================================================
// AUTH SCREEN (login + register combined)
// =====================================================================
function AuthScreen({ onLoggedIn }) {
  const [mode, setMode] = useState('login'); // 'login' | 'register'
  const [fullName, setFullName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [role, setRole] = useState('passenger');
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);

  async function handleSubmit() {
    setError('');
    setLoading(true);
    try {
      if (mode === 'register') {
        await registerUser({ full_name: fullName.trim(), email: email.trim(), password, role });
      }
      const user = await loginUser({ email: email.trim(), password });
      onLoggedIn(user);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }

  return (
    <KeyboardAvoidingView style={{ flex: 1, backgroundColor: colors.navy }} behavior={Platform.OS === 'ios' ? 'padding' : undefined}>
      <ScrollView contentContainerStyle={{ flexGrow: 1, justifyContent: 'center', padding: 28 }}>
        <Text style={s.eyebrow}>TRAIN SCHEDULE &amp; RESERVATION SYSTEM</Text>
        <Text style={s.title}>{mode === 'login' ? 'Sign in' : 'Create your account'}</Text>

        <View style={s.card}>
          {mode === 'register' && (
            <Field label="Full name" value={fullName} onChangeText={setFullName} placeholder="Ahmed Al-Otaibi" />
          )}
          <Field label="Email" value={email} onChangeText={setEmail} autoCapitalize="none" keyboardType="email-address" placeholder="you@example.com" />
          <Field label="Password" value={password} onChangeText={setPassword} secureTextEntry placeholder="••••••••" />

          {mode === 'register' && (
            <>
              <Text style={s.label}>Account type</Text>
              <View style={{ flexDirection: 'row', gap: 10 }}>
                <RoleOption label="Passenger" selected={role === 'passenger'} onPress={() => setRole('passenger')} />
                <RoleOption label="Staff" selected={role === 'staff'} onPress={() => setRole('staff')} />
              </View>
            </>
          )}

          <View style={{ marginTop: 18 }}>
            <Button title={mode === 'login' ? 'Sign in' : 'Create account'} onPress={handleSubmit} loading={loading} />
          </View>
          <Banner message={error} type="error" />
        </View>

        <Text style={s.footerText}>
          {mode === 'login' ? 'No account yet? ' : 'Already have an account? '}
          <Text style={s.link} onPress={() => { setMode(mode === 'login' ? 'register' : 'login'); setError(''); }}>
            {mode === 'login' ? 'Create one' : 'Sign in'}
          </Text>
        </Text>
      </ScrollView>
    </KeyboardAvoidingView>
  );
}

function RoleOption({ label, selected, onPress }) {
  return (
    <Pressable
      onPress={onPress}
      style={[s.roleOption, selected && { borderColor: colors.amber, backgroundColor: 'rgba(242,169,59,0.08)' }]}
    >
      <Text style={{ color: selected ? colors.amber : colors.offWhite, fontWeight: '600' }}>{label}</Text>
    </Pressable>
  );
}

// =====================================================================
// PASSENGER: SEARCH & BOOK
// =====================================================================
function SearchBookScreen({ user }) {
  const [origin, setOrigin] = useState('');
  const [destination, setDestination] = useState('');
  const [schedules, setSchedules] = useState([]);
  const [selected, setSelected] = useState(null);
  const [seats, setSeats] = useState('1');
  const [bookError, setBookError] = useState('');
  const [bookOk, setBookOk] = useState('');
  const [booking, setBooking] = useState(false);

  const run = useCallback(() => {
    setSchedules(searchSchedules({ origin: origin.trim(), destination: destination.trim() }));
  }, [origin, destination]);

  useEffect(() => { run(); }, []);

  function openBooking(sch) {
    setSelected(sch);
    setSeats('1');
    setBookError('');
    setBookOk('');
  }

  async function confirm() {
    const n = parseInt(seats, 10);
    if (!n || n <= 0) { setBookError('Enter a valid number of seats.'); return; }
    setBooking(true);
    setBookError('');
    try {
      bookSeats(user.id, selected.id, n);
      setBookOk('Reservation confirmed!');
      setTimeout(() => { setSelected(null); run(); }, 800);
    } catch (err) {
      setBookError(err.message);
    } finally {
      setBooking(false);
    }
  }

  return (
    <View style={{ flex: 1, backgroundColor: colors.navy, padding: 20 }}>
      <Text style={s.eyebrow}>SEARCH</Text>
      <Text style={s.title}>Find your train</Text>

      <View style={{ flexDirection: 'row', gap: 10 }}>
        <View style={{ flex: 1 }}><Field placeholder="From" value={origin} onChangeText={setOrigin} /></View>
        <View style={{ flex: 1 }}><Field placeholder="To" value={destination} onChangeText={setDestination} /></View>
      </View>
      <Button title="Search" onPress={run} />

      <FlatList
        data={schedules}
        keyExtractor={(i) => String(i.id)}
        contentContainerStyle={{ paddingTop: 16, paddingBottom: 40 }}
        ListEmptyComponent={<Empty text="No trains found." />}
        renderItem={({ item }) => (
          <View style={s.card}>
            <Text style={s.cardTitle}>{item.train_name} · {item.train_number}</Text>
            <Text style={s.cardRoute}>{item.origin} → {item.destination}</Text>
            <Text style={s.cardMeta}>Dep {fmt(item.departure_time)}</Text>
            <Text style={s.price}>{Number(item.price).toFixed(2)} SAR · {item.available_seats} seats left</Text>
            <View style={{ marginTop: 10 }}>
              <Button
                title={item.available_seats === 0 ? 'Fully booked' : 'Book this train'}
                onPress={() => openBooking(item)}
                disabled={item.available_seats === 0}
              />
            </View>
          </View>
        )}
      />

      <Modal visible={!!selected} transparent animationType="fade" onRequestClose={() => setSelected(null)}>
        <View style={s.modalOverlay}>
          <View style={s.card}>
            {selected && (
              <>
                <Text style={s.cardTitle}>{selected.train_name}</Text>
                <Text style={s.cardRoute}>{selected.origin} → {selected.destination}</Text>
                <Field label="Number of seats" keyboardType="number-pad" value={seats} onChangeText={setSeats} />
                <Text style={s.price}>Total: {(selected.price * (parseInt(seats, 10) || 0)).toFixed(2)} SAR</Text>
                <View style={{ flexDirection: 'row', gap: 10, marginTop: 16 }}>
                  <View style={{ flex: 1 }}><Button title="Confirm" onPress={confirm} loading={booking} /></View>
                  <View style={{ flex: 1 }}><Button title="Cancel" variant="secondary" onPress={() => setSelected(null)} /></View>
                </View>
                <Banner message={bookError} type="error" />
                <Banner message={bookOk} type="success" />
              </>
            )}
          </View>
        </View>
      </Modal>
    </View>
  );
}

// =====================================================================
// PASSENGER: MY BOOKINGS
// =====================================================================
function MyBookingsScreen({ user }) {
  const [bookings, setBookings] = useState([]);
  const load = useCallback(() => setBookings(getMyReservations(user.id)), [user.id]);
  useEffect(() => { load(); }, []);

  function onCancel(id) {
    Alert.alert('Cancel reservation', 'Seats will be released. Continue?', [
      { text: 'No', style: 'cancel' },
      { text: 'Yes', style: 'destructive', onPress: () => { try { cancelReservation(id, user.id, user.role); load(); } catch (e) { Alert.alert('Error', e.message); } } }
    ]);
  }

  return (
    <View style={{ flex: 1, backgroundColor: colors.navy, padding: 20 }}>
      <Text style={s.eyebrow}>RESERVATIONS</Text>
      <Text style={s.title}>My bookings</Text>
      <FlatList
        data={bookings}
        keyExtractor={(i) => String(i.id)}
        contentContainerStyle={{ paddingTop: 16, paddingBottom: 40 }}
        ListEmptyComponent={<Empty text="You have no reservations yet." />}
        renderItem={({ item }) => (
          <View style={s.card}>
            <Text style={s.cardTitle}>{item.train_name}</Text>
            <Text style={s.cardRoute}>{item.origin} → {item.destination}</Text>
            <Text style={s.cardMeta}>Departs {fmt(item.departure_time)}</Text>
            <Text style={s.price}>{item.seats_booked} seat(s) · {Number(item.total_price).toFixed(2)} SAR · {item.status}</Text>
            {item.status === 'confirmed' && (
              <View style={{ marginTop: 10 }}>
                <Button title="Cancel reservation" variant="danger" onPress={() => onCancel(item.id)} />
              </View>
            )}
          </View>
        )}
      />
    </View>
  );
}

// =====================================================================
// STAFF: MANAGE SCHEDULES (list + inline add/edit form)
// =====================================================================
function StaffSchedulesScreen() {
  const [schedules, setSchedules] = useState([]);
  const [editing, setEditing] = useState(null); // null = list, {} = new, {...} = edit
  const load = useCallback(() => setSchedules(searchSchedules()), []);
  useEffect(() => { load(); }, []);

  function onDelete(id) {
    Alert.alert('Delete schedule', 'This cannot be undone.', [
      { text: 'Cancel', style: 'cancel' },
      { text: 'Delete', style: 'destructive', onPress: () => { try { deleteSchedule(id); load(); } catch (e) { Alert.alert('Error', e.message); } } }
    ]);
  }

  if (editing !== null) {
    return <ScheduleForm existing={editing.id ? editing : null} onDone={() => { setEditing(null); load(); }} />;
  }

  return (
    <View style={{ flex: 1, backgroundColor: colors.navy, padding: 20 }}>
      <View style={{ flexDirection: 'row', justifyContent: 'space-between', alignItems: 'center' }}>
        <View>
          <Text style={s.eyebrow}>STAFF</Text>
          <Text style={s.title}>Manage schedules</Text>
        </View>
        <Button title="+ Add" onPress={() => setEditing({})} />
      </View>

      <FlatList
        data={schedules}
        keyExtractor={(i) => String(i.id)}
        contentContainerStyle={{ paddingTop: 16, paddingBottom: 40 }}
        ListEmptyComponent={<Empty text="No schedules yet." />}
        renderItem={({ item }) => (
          <View style={s.card}>
            <Text style={s.cardTitle}>{item.train_name} · {item.train_number}</Text>
            <Text style={s.cardRoute}>{item.origin} → {item.destination}</Text>
            <Text style={s.cardMeta}>Dep {fmt(item.departure_time)}</Text>
            <Text style={s.price}>{item.available_seats}/{item.total_seats} seats · {Number(item.price).toFixed(2)} SAR</Text>
            <View style={{ flexDirection: 'row', gap: 10, marginTop: 10 }}>
              <View style={{ flex: 1 }}><Button title="Edit" variant="secondary" onPress={() => setEditing(item)} /></View>
              <View style={{ flex: 1 }}><Button title="Delete" variant="danger" onPress={() => onDelete(item.id)} /></View>
            </View>
          </View>
        )}
      />
    </View>
  );
}

function ScheduleForm({ existing, onDone }) {
  const [trainName, setTrainName] = useState(existing?.train_name ?? '');
  const [trainNumber, setTrainNumber] = useState(existing?.train_number ?? '');
  const [origin, setOrigin] = useState(existing?.origin ?? '');
  const [destination, setDestination] = useState(existing?.destination ?? '');
  const [departureTime, setDepartureTime] = useState(existing?.departure_time?.slice(0, 16) ?? '');
  const [arrivalTime, setArrivalTime] = useState(existing?.arrival_time?.slice(0, 16) ?? '');
  const [totalSeats, setTotalSeats] = useState(existing ? String(existing.total_seats) : '');
  const [price, setPrice] = useState(existing ? String(existing.price) : '');
  const [error, setError] = useState('');
  const [saving, setSaving] = useState(false);

  function handleSave() {
    setError('');
    setSaving(true);
    try {
      const payload = {
        train_name: trainName.trim(),
        train_number: trainNumber.trim(),
        origin: origin.trim(),
        destination: destination.trim(),
        departure_time: departureTime.trim(),
        arrival_time: arrivalTime.trim(),
        total_seats: parseInt(totalSeats, 10),
        price: parseFloat(price)
      };
      if (existing) updateSchedule(existing.id, payload);
      else createSchedule(payload);
      onDone();
    } catch (err) {
      setError(err.message);
    } finally {
      setSaving(false);
    }
  }

  return (
    <ScrollView style={{ flex: 1, backgroundColor: colors.navy }} contentContainerStyle={{ padding: 20 }}>
      <Text style={s.eyebrow}>{existing ? 'EDIT SCHEDULE' : 'NEW SCHEDULE'}</Text>
      <Text style={s.title}>{existing ? existing.train_name : 'Add a schedule'}</Text>

      <Field label="Train name" value={trainName} onChangeText={setTrainName} placeholder="Al-Haramain Express" />
      <Field label="Train number" value={trainNumber} onChangeText={setTrainNumber} placeholder="TR-101" />
      <Field label="Origin" value={origin} onChangeText={setOrigin} placeholder="Riyadh" />
      <Field label="Destination" value={destination} onChangeText={setDestination} placeholder="Jeddah" />
      <Field label="Departure (YYYY-MM-DDTHH:mm)" value={departureTime} onChangeText={setDepartureTime} placeholder="2026-08-01T08:00" />
      <Field label="Arrival (YYYY-MM-DDTHH:mm)" value={arrivalTime} onChangeText={setArrivalTime} placeholder="2026-08-01T12:30" />
      <Field label="Total seats" value={totalSeats} onChangeText={setTotalSeats} keyboardType="number-pad" placeholder="200" />
      <Field label="Price (SAR)" value={price} onChangeText={setPrice} keyboardType="decimal-pad" placeholder="350.00" />

      <View style={{ flexDirection: 'row', gap: 10, marginTop: 18, marginBottom: 40 }}>
        <View style={{ flex: 1 }}><Button title={existing ? 'Save changes' : 'Add schedule'} onPress={handleSave} loading={saving} /></View>
        <View style={{ flex: 1 }}><Button title="Cancel" variant="secondary" onPress={onDone} /></View>
      </View>
      <Banner message={error} type="error" />
    </ScrollView>
  );
}

// =====================================================================
// STAFF: REPORTS
// =====================================================================
function StaffReportsScreen() {
  const [data, setData] = useState({ occupancy: [], revenue: { count: 0, total: 0 } });
  useEffect(() => { setData(getReports()); }, []);

  return (
    <ScrollView style={{ flex: 1, backgroundColor: colors.navy }} contentContainerStyle={{ padding: 20, paddingBottom: 40 }}>
      <Text style={s.eyebrow}>STAFF</Text>
      <Text style={s.title}>Reports</Text>

      <View style={s.card}>
        <Text style={{ color: colors.amber, fontSize: 22, fontWeight: '700' }}>{Number(data.revenue.total).toFixed(2)} SAR</Text>
        <Text style={{ color: colors.textMuted, fontSize: 12.5, marginTop: 4 }}>
          Total revenue · {data.revenue.count} confirmed reservation(s)
        </Text>
      </View>

      <Text style={[s.title, { fontSize: 16, marginTop: 20, marginBottom: 8 }]}>Occupancy rate</Text>
      {data.occupancy.length === 0 ? (
        <Empty text="No schedules yet." />
      ) : (
        data.occupancy.map((o) => (
          <View key={o.id} style={s.card}>
            <Text style={s.cardTitle}>{o.train_name} · {o.train_number}</Text>
            <Text style={s.cardRoute}>{o.origin} → {o.destination}</Text>
            <Text style={s.price}>{o.booked}/{o.total_seats} booked · {o.occupancy_percent}%</Text>
          </View>
        ))
      )}
    </ScrollView>
  );
}

// =====================================================================
// SIMPLE TAB BAR (no external navigation library needed)
// =====================================================================
function TabBar({ tabs, active, onChange }) {
  return (
    <View style={s.tabBar}>
      {tabs.map((t) => (
        <Pressable key={t.key} onPress={() => onChange(t.key)} style={s.tabItem}>
          <Text style={{ color: active === t.key ? colors.amber : colors.textMuted, fontWeight: '600', fontSize: 13 }}>
            {t.label}
          </Text>
        </Pressable>
      ))}
    </View>
  );
}

// =====================================================================
// ROOT APP
// =====================================================================
export default function App() {
  const [ready, setReady] = useState(false);
  const [dbError, setDbError] = useState(null);
  const [user, setUser] = useState(null);
  const [tab, setTab] = useState('search');

  useEffect(() => {
    try {
      initDatabase();
      setReady(true);
    } catch (err) {
      setDbError(err.message);
    }
  }, []);

  if (dbError) {
    return (
      <View style={[s.center, { backgroundColor: colors.navy }]}>
        <Text style={{ color: '#ff8b7c', textAlign: 'center' }}>Database error: {dbError}</Text>
      </View>
    );
  }
  if (!ready) {
    return (
      <View style={[s.center, { backgroundColor: colors.navy }]}>
        <ActivityIndicator color={colors.amber} size="large" />
      </View>
    );
  }
  if (!user) {
    return <AuthScreen onLoggedIn={(u) => { setUser(u); setTab(u.role === 'staff' ? 'schedules' : 'search'); }} />;
  }

  const passengerTabs = [
    { key: 'search', label: 'Book a Ticket' },
    { key: 'bookings', label: 'My Bookings' }
  ];
  const staffTabs = [
    { key: 'schedules', label: 'Schedules' },
    { key: 'reports', label: 'Reports' }
  ];
  const tabs = user.role === 'staff' ? staffTabs : passengerTabs;

  return (
    <View style={{ flex: 1, backgroundColor: colors.navy }}>
      <View style={s.header}>
        <Text style={{ color: colors.offWhite, fontWeight: '700' }}>{user.full_name}</Text>
        <Pressable onPress={() => setUser(null)}>
          <Text style={{ color: colors.amber, fontWeight: '600' }}>Sign out</Text>
        </Pressable>
      </View>

      <View style={{ flex: 1 }}>
        {user.role === 'staff' ? (
          tab === 'schedules' ? <StaffSchedulesScreen /> : <StaffReportsScreen />
        ) : tab === 'search' ? (
          <SearchBookScreen user={user} />
        ) : (
          <MyBookingsScreen user={user} />
        )}
      </View>

      <TabBar tabs={tabs} active={tab} onChange={setTab} />
    </View>
  );
}

// =====================================================================
// STYLES
// =====================================================================
const s = StyleSheet.create({
  center: { flex: 1, alignItems: 'center', justifyContent: 'center', padding: 24 },
  eyebrow: { color: colors.amber, fontSize: 11, letterSpacing: 1.5, fontWeight: '700', marginTop: 10 },
  title: { color: colors.offWhite, fontSize: 24, fontWeight: '700', marginTop: 4, marginBottom: 14 },
  card: {
    backgroundColor: colors.navyCard,
    borderRadius: 8,
    borderWidth: 1,
    borderColor: colors.border,
    padding: 18,
    marginBottom: 14
  },
  cardTitle: { color: colors.offWhite, fontSize: 15.5, fontWeight: '700' },
  cardRoute: { color: colors.offWhite, fontSize: 14, marginTop: 8 },
  cardMeta: { color: colors.textMuted, fontSize: 12.5, marginTop: 4 },
  price: { color: colors.amber, fontSize: 14.5, fontWeight: '700', marginTop: 8 },
  label: { fontSize: 12.5, color: colors.textMuted, marginBottom: 6, marginTop: 10 },
  input: {
    backgroundColor: colors.navy,
    borderWidth: 1,
    borderColor: colors.border,
    borderRadius: 8,
    paddingHorizontal: 12,
    paddingVertical: 11,
    color: colors.offWhite,
    fontSize: 15
  },
  btn: {
    backgroundColor: colors.amber,
    paddingVertical: 13,
    borderRadius: 8,
    alignItems: 'center',
    justifyContent: 'center',
    marginTop: 8
  },
  btnSecondary: { backgroundColor: 'transparent', borderWidth: 1, borderColor: colors.border },
  btnDanger: { backgroundColor: colors.alert },
  btnText: { color: colors.navy, fontWeight: '600', fontSize: 15 },
  banner: { marginTop: 14, padding: 12, borderRadius: 8 },
  card2: {},
  modalOverlay: { flex: 1, backgroundColor: 'rgba(15,26,43,0.9)', justifyContent: 'center', padding: 24 },
  roleOption: {
    flex: 1,
    borderWidth: 1,
    borderColor: colors.border,
    borderRadius: 8,
    padding: 12,
    alignItems: 'center'
  },
  header: {
    flexDirection: 'row',
    justifyContent: 'space-between',
    alignItems: 'center',
    paddingHorizontal: 20,
    paddingTop: 50,
    paddingBottom: 14,
    backgroundColor: colors.navyLight,
    borderBottomWidth: 1,
    borderBottomColor: colors.border
  },
  tabBar: {
    flexDirection: 'row',
    backgroundColor: colors.navyLight,
    borderTopWidth: 1,
    borderTopColor: colors.border,
    paddingVertical: 14,
    paddingBottom: 24
  },
  tabItem: { flex: 1, alignItems: 'center' },
  footerText: { color: colors.textMuted, textAlign: 'center', marginTop: 24, fontSize: 13.5 },
  link: { color: colors.amber, fontWeight: '600' }
});
