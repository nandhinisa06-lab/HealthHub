import os
import re
import csv
import sqlite3
from pathlib import Path
from datetime import date, time, datetime

from flask import (
    Flask, render_template, request,
    redirect, flash, session
)

from werkzeug.security import (
    generate_password_hash,
    check_password_hash
)


app = Flask(__name__)

app.secret_key = os.environ.get(
    "SECRET_KEY",
    "healthhub-local-development-key-change-before-deployment"
)

app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

BASE_DIR = Path(__file__).resolve().parent
DATABASE = BASE_DIR / "database" / "healthhub.db"


# --------------------------------
# DATABASE CONNECTION
# --------------------------------

def get_db_connection():

    connection = sqlite3.connect(DATABASE)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")

    return connection


# --------------------------------
# DATE VALIDATION
# --------------------------------

def valid_date(value):

    try:
        return date.fromisoformat(value)
    except (ValueError, TypeError):
        return None


# --------------------------------
# TIME VALIDATION
# --------------------------------

def valid_time(value):

    try:
        return time.fromisoformat(value)
    except (ValueError, TypeError):
        return None


# --------------------------------
# CREATE DATABASE
# --------------------------------

def create_database():

    DATABASE.parent.mkdir(parents=True, exist_ok=True)

    connection = get_db_connection()

    try:

        connection.execute("""
            CREATE TABLE IF NOT EXISTS patients (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                full_name TEXT NOT NULL,
                email TEXT NOT NULL UNIQUE,
                phone TEXT NOT NULL,
                dob TEXT NOT NULL,
                gender TEXT NOT NULL,
                password_hash TEXT NOT NULL
            )
        """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS appointments (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                patient_id INTEGER NOT NULL,
                doctor_name TEXT NOT NULL,
                specialization TEXT NOT NULL,
                hospital TEXT NOT NULL,
                appointment_date TEXT NOT NULL,
                appointment_time TEXT NOT NULL,
                reason TEXT NOT NULL,
                status TEXT DEFAULT 'Pending',
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (patient_id) REFERENCES patients(id)
            )
        """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS health_records (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                patient_id INTEGER NOT NULL,
                record_title TEXT NOT NULL,
                doctor_name TEXT NOT NULL,
                diagnosis TEXT NOT NULL,
                medicines TEXT,
                visit_date TEXT NOT NULL,
                notes TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (patient_id) REFERENCES patients(id)
            )
        """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS providers (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                hospital_name TEXT NOT NULL,
                email TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL
            )
        """)

        provider = connection.execute("""
            SELECT id FROM providers
            WHERE email = ?
        """, ("citycare@healthhub.com",)).fetchone()

        if not provider:

            connection.execute("""
                INSERT INTO providers (
                    hospital_name, email, password_hash
                )
                VALUES (?, ?, ?)
            """, (
                "City Care Hospital",
                "citycare@healthhub.com",
                generate_password_hash("CityCare@123")
            ))

        # DOCTOR ACCOUNTS

        connection.execute("""
            CREATE TABLE IF NOT EXISTS doctors (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                doctor_name TEXT NOT NULL,
                email TEXT NOT NULL UNIQUE,
                specialization TEXT NOT NULL,
                hospital_name TEXT NOT NULL,
                password_hash TEXT NOT NULL
            )
        """)

        doctor = connection.execute("""
            SELECT id FROM doctors
            WHERE email = ?
        """, ("drarun@healthhub.com",)).fetchone()

        if not doctor:

            connection.execute("""
                INSERT INTO doctors (
                    doctor_name, email, specialization,
                    hospital_name, password_hash
                )
                VALUES (?, ?, ?, ?, ?)
            """, (
                "Dr. Arun Kumar",
                "drarun@healthhub.com",
                "Cardiology",
                "City Care Hospital",
                generate_password_hash("Doctor@123")
            ))

        connection.commit()

    finally:
        connection.close()


# --------------------------------
# HOME
# --------------------------------

@app.route("/")
def home():

    return render_template("index.html")


# --------------------------------
# PATIENT REGISTER
# --------------------------------

@app.route("/register", methods=["GET", "POST"])
def register():

    if request.method == "POST":

        full_name = request.form.get("full_name", "").strip()
        email = request.form.get("email", "").strip().lower()
        phone = request.form.get("phone", "").strip()
        dob = request.form.get("dob", "")
        gender = request.form.get("gender", "")
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")

        if not all([
            full_name, email, phone,
            dob, gender, password, confirm_password
        ]):
            flash("Please fill in all required fields.", "error")
            return redirect("/register")

        if len(full_name) < 2:
            flash("Please enter a valid full name.", "error")
            return redirect("/register")

        if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
            flash("Please enter a valid email address.", "error")
            return redirect("/register")

        if not phone.isdigit() or not 10 <= len(phone) <= 15:
            flash("Please enter a valid phone number.", "error")
            return redirect("/register")

        birth_date = valid_date(dob)

        if not birth_date or birth_date > date.today():
            flash("Please enter a valid date of birth.", "error")
            return redirect("/register")

        if password != confirm_password:
            flash("Passwords do not match.", "error")
            return redirect("/register")

        if len(password) < 8:
            flash("Password must contain at least 8 characters.", "error")
            return redirect("/register")

        password_hash = generate_password_hash(password)

        connection = get_db_connection()

        try:

            connection.execute("""
                INSERT INTO patients
                (full_name, email, phone, dob, gender, password_hash)
                VALUES (?, ?, ?, ?, ?, ?)
            """, (
                full_name, email, phone, dob,
                gender, password_hash
            ))

            connection.commit()

            flash(
                "Registration successful! You can now log in.",
                "success"
            )

            return redirect("/login")

        except sqlite3.IntegrityError:

            flash(
                "This email address is already registered.",
                "error"
            )

            return redirect("/register")

        finally:
            connection.close()

    return render_template("register.html")


# --------------------------------
# PATIENT LOGIN
# --------------------------------

@app.route("/login", methods=["GET", "POST"])
def login():

    if request.method == "POST":

        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        if not email or not password:
            flash("Please enter your email and password.", "error")
            return redirect("/login")

        connection = get_db_connection()

        try:

            patient = connection.execute("""
                SELECT *
                FROM patients
                WHERE email = ?
            """, (email,)).fetchone()

        finally:
            connection.close()

        if patient and check_password_hash(
            patient["password_hash"], password
        ):

            session.clear()

            session["patient_id"] = patient["id"]
            session["patient_name"] = patient["full_name"]

            flash(
                "Login successful! Welcome to HealthHub.",
                "success"
            )

            return redirect("/dashboard")

        flash("Invalid email or password.", "error")
        return redirect("/login")

    return render_template("login.html")


# --------------------------------
# PATIENT DASHBOARD
# --------------------------------

@app.route("/dashboard")
def dashboard():

    if "patient_id" not in session:
        flash("Please login to continue.", "error")
        return redirect("/login")

    return render_template(
        "dashboard.html",
        patient_name=session["patient_name"]
    )


# --------------------------------
# DOCTORS
# --------------------------------

@app.route("/doctors")
def doctors():

    if "patient_id" not in session:
        flash("Please login to continue.", "error")
        return redirect("/login")

    return render_template("doctors.html")


# --------------------------------
# HOSPITALS
# --------------------------------

@app.route("/hospitals")
def hospitals():

    if "patient_id" not in session:
        flash("Please login to continue.", "error")
        return redirect("/login")

    csv_file = BASE_DIR / "hospitals.csv"
    hospital_list = []

    try:

        with open(
            csv_file,
            "r",
            encoding="utf-8-sig",
            newline=""
        ) as file:

            reader = csv.DictReader(file)

            for row in reader:
                hospital_list.append(row)

    except FileNotFoundError:

        flash(
            "Hospital dataset file was not found.",
            "error"
        )

    except Exception as error:

        print("Hospital CSV Error:", error)

        flash(
            "Unable to load hospital information.",
            "error"
        )

    return render_template(
        "hospitals.html",
        hospitals=hospital_list
    )


# --------------------------------
# MEDICAL CAMPS
# --------------------------------

@app.route("/medical-camps")
def medical_camps():

    if "patient_id" not in session:
        flash("Please login to continue.", "error")
        return redirect("/login")

    return render_template("medical_camps.html")


# --------------------------------
# BOOK APPOINTMENT
# --------------------------------

@app.route("/book-appointment", methods=["GET", "POST"])
def book_appointment():

    if "patient_id" not in session:
        flash("Please login to book an appointment.", "error")
        return redirect("/login")

    doctor_name = request.args.get("doctor", "")
    specialization = request.args.get("specialization", "")
    hospital = request.args.get("hospital", "")

    if request.method == "POST":

        doctor_name = request.form.get("doctor_name", "").strip()
        specialization = request.form.get("specialization", "").strip()
        hospital = request.form.get("hospital", "").strip()
        appointment_date = request.form.get("appointment_date", "")
        appointment_time = request.form.get("appointment_time", "")
        reason = request.form.get("reason", "").strip()

        if not all([
            doctor_name, specialization, hospital,
            appointment_date, appointment_time, reason
        ]):
            flash("Please fill in all appointment details.", "error")
            return redirect("/book-appointment")

        selected_date = valid_date(appointment_date)

        if not selected_date:
            flash("Please enter a valid appointment date.", "error")
            return redirect("/book-appointment")

        if selected_date < date.today():
            flash("Past appointment dates are not allowed.", "error")
            return redirect("/book-appointment")

        selected_time = valid_time(appointment_time)

        if not selected_time:
            flash("Please select a valid appointment time.", "error")
            return redirect("/book-appointment")

        if selected_date == date.today():

            current_time = datetime.now().time().replace(
                second=0, microsecond=0
            )

            if selected_time.replace(
                second=0, microsecond=0
            ) <= current_time:

                flash(
                    "Please select a future appointment time.",
                    "error"
                )
                return redirect("/book-appointment")

        connection = get_db_connection()

        try:

            connection.execute("""
                INSERT INTO appointments (
                    patient_id, doctor_name, specialization, hospital,
                    appointment_date, appointment_time, reason
                )
                VALUES (?, ?, ?, ?, ?, ?, ?)
            """, (
                session["patient_id"],
                doctor_name,
                specialization,
                hospital,
                appointment_date,
                appointment_time,
                reason
            ))

            connection.commit()

        finally:
            connection.close()

        flash(
            "Appointment request submitted successfully!",
            "success"
        )

        return redirect("/my-appointments")

    return render_template(
        "book_appointment.html",
        doctor_name=doctor_name,
        specialization=specialization,
        hospital=hospital
    )


# --------------------------------
# MY APPOINTMENTS
# --------------------------------

@app.route("/my-appointments")
def my_appointments():

    if "patient_id" not in session:
        flash("Please login to continue.", "error")
        return redirect("/login")

    connection = get_db_connection()

    try:

        appointments = connection.execute("""
            SELECT *
            FROM appointments
            WHERE patient_id = ?
            ORDER BY appointment_date DESC, appointment_time DESC
        """, (session["patient_id"],)).fetchall()

    finally:
        connection.close()

    return render_template(
        "my_appointments.html",
        appointments=appointments
    )


# --------------------------------
# APPOINTMENT TRACKING
# --------------------------------

@app.route("/track-appointments")
def track_appointments():

    if "patient_id" not in session:
        flash("Please login to continue.", "error")
        return redirect("/login")

    connection = get_db_connection()

    try:

        appointments = connection.execute("""
            SELECT *
            FROM appointments
            WHERE patient_id = ?
            ORDER BY id DESC
        """, (session["patient_id"],)).fetchall()

    finally:
        connection.close()

    return render_template(
        "track_appointments.html",
        appointments=appointments
    )


# --------------------------------
# HEALTH RECORDS
# --------------------------------

@app.route("/health-records", methods=["GET", "POST"])
def health_records():

    if "patient_id" not in session:
        flash("Please login to continue.", "error")
        return redirect("/login")

    if request.method == "POST":

        record_title = request.form.get("record_title", "").strip()
        doctor_name = request.form.get("doctor_name", "").strip()
        diagnosis = request.form.get("diagnosis", "").strip()
        medicines = request.form.get("medicines", "").strip()
        visit_date = request.form.get("visit_date", "")
        notes = request.form.get("notes", "").strip()

        if not all([
            record_title, doctor_name,
            diagnosis, visit_date
        ]):
            flash("Please fill in all required fields.", "error")
            return redirect("/health-records")

        selected_date = valid_date(visit_date)

        if not selected_date:
            flash("Please enter a valid visit date.", "error")
            return redirect("/health-records")

        if selected_date > date.today():
            flash("Future health record dates are not allowed.", "error")
            return redirect("/health-records")

        connection = get_db_connection()

        try:

            connection.execute("""
                INSERT INTO health_records (
                    patient_id, record_title, doctor_name,
                    diagnosis, medicines, visit_date, notes
                )
                VALUES (?, ?, ?, ?, ?, ?, ?)
            """, (
                session["patient_id"],
                record_title,
                doctor_name,
                diagnosis,
                medicines,
                visit_date,
                notes
            ))

            connection.commit()

        finally:
            connection.close()

        flash("Health record saved successfully!", "success")

        return redirect("/health-records")

    connection = get_db_connection()

    try:

        records = connection.execute("""
            SELECT *
            FROM health_records
            WHERE patient_id = ?
            ORDER BY visit_date DESC, id DESC
        """, (session["patient_id"],)).fetchall()

    finally:
        connection.close()

    return render_template(
        "health_records.html",
        records=records,
        patient_name=session["patient_name"]
    )


# ================================================
# DOCTOR LOGIN AND DASHBOARD
# ================================================

@app.route("/doctor-login", methods=["GET", "POST"])
def doctor_login():

    if request.method == "POST":

        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        if not email or not password:
            flash("Please enter email and password.", "error")
            return redirect("/doctor-login")

        connection = get_db_connection()

        try:

            doctor = connection.execute("""
                SELECT *
                FROM doctors
                WHERE email = ?
            """, (email,)).fetchone()

        finally:
            connection.close()

        if doctor and check_password_hash(
            doctor["password_hash"], password
        ):

            session.clear()

            session["doctor_id"] = doctor["id"]
            session["doctor_name"] = doctor["doctor_name"]
            session["doctor_specialization"] = doctor["specialization"]
            session["doctor_hospital"] = doctor["hospital_name"]

            flash("Doctor login successful.", "success")

            return redirect("/doctor-dashboard")

        flash("Invalid doctor login details.", "error")
        return redirect("/doctor-login")

    return render_template("doctor_login.html")


@app.route("/doctor-dashboard")
def doctor_dashboard():

    if "doctor_id" not in session:
        flash("Please login as a doctor to continue.", "error")
        return redirect("/doctor-login")

    connection = get_db_connection()

    try:

        appointments = connection.execute("""
            SELECT
                appointments.*,
                patients.full_name,
                patients.email,
                patients.phone
            FROM appointments
            JOIN patients
                ON appointments.patient_id = patients.id
            WHERE LOWER(TRIM(appointments.doctor_name)) =
                  LOWER(TRIM(?))
            ORDER BY appointments.appointment_date DESC,
                     appointments.appointment_time DESC
        """, (session["doctor_name"],)).fetchall()

    finally:
        connection.close()

    return render_template(
        "doctor_dashboard.html",
        appointments=appointments,
        doctor_name=session["doctor_name"],
        specialization=session["doctor_specialization"],
        hospital_name=session["doctor_hospital"]
    )


@app.route("/doctor-logout")
def doctor_logout():

    if "doctor_id" not in session:
        return redirect("/doctor-login")

    session.clear()

    flash("Doctor logged out successfully.", "success")

    return redirect("/doctor-login")


# ================================================
# PROVIDER / HOSPITAL LOGIN
# ================================================

@app.route("/provider-login", methods=["GET", "POST"])
def provider_login():

    if request.method == "POST":

        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        if not email or not password:
            flash("Please enter email and password.", "error")
            return redirect("/provider-login")

        connection = get_db_connection()

        try:

            provider = connection.execute("""
                SELECT *
                FROM providers
                WHERE email = ?
            """, (email,)).fetchone()

        finally:
            connection.close()

        if provider and check_password_hash(
            provider["password_hash"], password
        ):

            session.clear()

            session["provider_id"] = provider["id"]
            session["provider_name"] = provider["hospital_name"]

            flash("Hospital login successful.", "success")

            return redirect("/provider-dashboard")

        flash("Invalid hospital login details.", "error")
        return redirect("/provider-login")

    return render_template("provider_login.html")


# --------------------------------
# PROVIDER DASHBOARD
# --------------------------------

@app.route("/provider-dashboard")
def provider_dashboard():

    if "provider_id" not in session:
        flash("Please login as a hospital to continue.", "error")
        return redirect("/provider-login")

    connection = get_db_connection()

    try:

        appointments = connection.execute("""
            SELECT
                appointments.*,
                patients.full_name,
                patients.email,
                patients.phone
            FROM appointments
            JOIN patients
                ON appointments.patient_id = patients.id
            WHERE appointments.hospital = ?
            ORDER BY appointments.id DESC
        """, (session["provider_name"],)).fetchall()

    finally:
        connection.close()

    return render_template(
        "provider_dashboard.html",
        appointments=appointments,
        provider_name=session["provider_name"]
    )


# --------------------------------
# CONFIRM / REJECT APPOINTMENT
# --------------------------------

@app.route(
    "/provider-update-appointment/<int:appointment_id>",
    methods=["POST"]
)
def provider_update_appointment(appointment_id):

    if "provider_id" not in session:
        flash("Please login as a hospital to continue.", "error")
        return redirect("/provider-login")

    new_status = request.form.get("status", "")

    if new_status not in ["Confirmed", "Rejected"]:
        flash("Invalid appointment status.", "error")
        return redirect("/provider-dashboard")

    connection = get_db_connection()

    try:

        appointment = connection.execute("""
            SELECT id
            FROM appointments
            WHERE id = ?
            AND hospital = ?
        """, (
            appointment_id,
            session["provider_name"]
        )).fetchone()

        if not appointment:

            flash("Appointment not found.", "error")

        else:

            connection.execute("""
                UPDATE appointments
                SET status = ?
                WHERE id = ?
                AND hospital = ?
            """, (
                new_status,
                appointment_id,
                session["provider_name"]
            ))

            connection.commit()

            flash(
                f"Appointment {new_status.lower()} successfully.",
                "success"
            )

    finally:
        connection.close()

    return redirect("/provider-dashboard")


# --------------------------------
# PROVIDER LOGOUT
# --------------------------------

@app.route("/provider-logout")
def provider_logout():

    if "provider_id" not in session:
        return redirect("/provider-login")

    session.clear()

    flash(
        "Hospital logged out successfully.",
        "success"
    )

    return redirect("/provider-login")


# --------------------------------
# PATIENT LOGOUT
# --------------------------------

@app.route("/logout")
def logout():

    session.clear()

    flash("You have logged out successfully.", "success")

    return redirect("/login")


# --------------------------------
# RUN APPLICATION
# --------------------------------

if __name__ == "__main__":

    create_database()

    app.run(debug=False)