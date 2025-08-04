from flask import render_template, request, redirect, url_for, session, flash, send_from_directory
from functools import wraps
from db import get_db_connection, read_all_entries, update_entry, init_db, init_excel, save_to_excel, Config, get_department_name, get_division_name
from auth import validate_user, ldap_auth, register_user
import pandas as pd
import os
import logging
import pymysql
import re
import bcrypt
from config import Config
from datetime import datetime

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not session.get('user_logged_in'):
            flash('Please log in to continue.', 'warning')
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated_function

def admin_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not session.get('is_admin'):
            flash('Admin access required.', 'danger')
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated_function

def admin_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not session.get('is_admin'):
            flash("Admin access required", "danger")
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated_function

def get_current_week_sheet_name():
    today = datetime.now()
    year, week_num, _ = today.isocalendar()
    return f"{year}-W{week_num:02d}"

def init_routes(app):
    @app.route('/', methods=['GET', 'POST'])
    @app.route('/login', methods=['GET', 'POST'])
    def login():
        if request.method == 'POST':
            username = request.form.get('username')
            password = request.form.get('password')
            login_type = request.form.get('login_type', 'user')

            if '@' in username:
                username = username.split('@')[0]

            if login_type == 'admin':
                # Check against database for is_admin
                user = validate_user(username, password)
                if user and user['is_admin'] == 1:
                    session['user_logged_in'] = True
                    session['username'] = username
                    session['is_admin'] = True
                    session['id'] = user['id']
                    return redirect(url_for('submissions'))  # Admin view
                elif ldap_auth(username, password):
                    conn = get_db_connection()
                    cursor = conn.cursor(pymysql.cursors.DictCursor)
                    cursor.execute("SELECT * FROM users WHERE username = %s", (username,))
                    user = cursor.fetchone()
                    conn.close()
                    if user and user['is_admin'] == 1:
                        session['user_logged_in'] = True
                        session['username'] = username
                        session['is_admin'] = True
                        session['id'] = user['id']
                        return redirect(url_for('submissions'))  # Admin view
                flash('You are not an admin or credentials are wrong', 'danger')
            else:
                # regular user login
                user = validate_user(username, password)
                if user:
                    session['user_logged_in'] = True
                    session['username'] = username
                    session['id'] = user['id']
                    session['is_admin'] = user['is_admin'] == 1
                    return redirect(url_for('form_page'))

                elif ldap_auth(username, password):
                    conn = get_db_connection()
                    cursor = conn.cursor(pymysql.cursors.DictCursor)
                    cursor.execute("SELECT * FROM users WHERE username = %s", (username,))
                    user = cursor.fetchone()
                    conn.close()
                    session['user_logged_in'] = True
                    session['username'] = username
                    session['id'] = user['id'] if user else None
                    session['is_admin'] = user['is_admin'] == 1 if user else False
                    return redirect(url_for('form_page'))

                flash('Invalid username or password', 'danger')

        return render_template('login.html')

    @app.route('/signup', methods=['GET', 'POST'])
    def signup():
        conn = get_db_connection()
        cursor = conn.cursor()

        cursor.execute("SELECT Dept_ID, Name FROM Department")
        departments = cursor.fetchall()
        cursor.execute("SELECT Div_ID, Dept_ID, Name FROM Division")
        divisions = cursor.fetchall()

        if request.method == 'POST':
            try:
                username = request.form['username'].strip()
                password = request.form['password'].strip()
                confirm = request.form['confirm_password'].strip()
                email = request.form['email'].strip()
                fname = request.form['fname'].strip()
                lname = request.form['lname'].strip()
                dept_id = int(request.form['dept_id'])
                div_id = int(request.form['div_id'])

                valid_div = any(div['Div_ID'] == div_id and div['Dept_ID'] == dept_id for div in divisions)
                if not valid_div:
                    flash('Invalid division for selected department.', 'error')
                    return render_template('signup.html', departments=departments, divisions=divisions)

                if password != confirm:
                    flash('Passwords do not match.', 'error')
                    return render_template('signup.html', departments=departments, divisions=divisions)

                if len(password) < 8 or not re.search(r'\d', password):
                    flash('Password must be at least 8 characters with at least one number.', 'error')
                    return render_template('signup.html', departments=departments, divisions=divisions)

                result = register_user(username, password, email, fname, lname, dept_id, div_id)

                if result == 'success':
                    flash('Account created successfully! Please log in.', 'success')
                    return redirect(url_for('login'))
                elif result == 'username_taken':
                    flash('Username already taken.', 'error')
                elif result == 'email_taken':
                    flash('Email already registered.', 'error')
                else:
                    flash('Registration failed. Please try again.', 'error')

            except Exception as e:
                print(f"Signup error: {str(e)}")
                flash('An error occurred during registration.', 'error')
            finally:
                cursor.close()
                conn.close()

        return render_template('signup.html', departments=departments, divisions=divisions)

    @app.route('/toggle_admin/<int:id>', methods=['POST'])
    @admin_required
    def toggle_admin(id):
        admin_action_password = request.form.get('admin_action_password')

        if admin_action_password != Config.ADMIN_ACTION_PASSWORD:
            flash("Invalid admin action password.", "danger")
            return redirect(url_for('user_profiles'))

        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute("SELECT is_admin FROM users WHERE id = %s", (id,))
        user = cur.fetchone()

        if not user:
            flash("User not found.", "danger")
        else:
            new_status = not user['is_admin']
            cur.execute("UPDATE users SET is_admin = %s WHERE id = %s", (new_status, id))
            conn.commit()
            status = "granted" if new_status else "revoked"
            flash(f"Admin privileges {status}.", "success")

        cur.close()
        conn.close()
        return redirect(url_for('user_profiles'))

    @app.route('/form', methods=['GET', 'POST'])
    @login_required
    def form_page():
        init_excel()
        username = session['username']
        
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("""
            SELECT CONCAT(u.Fname, ' ', u.Lname) AS full_name, 
                   d.Name AS dept_name, dv.Name AS div_name
            FROM users u
            JOIN Department d ON u.Dept_ID = d.Dept_ID
            JOIN Division dv ON u.Div_ID = dv.Div_ID
            WHERE u.username = %s
        """, (username,))
        user_data = cursor.fetchone()
        cursor.close()
        conn.close()

        if not user_data:
            flash('User data not found. Please contact an administrator.', 'error')
            return redirect(url_for('login'))

        if request.method == 'POST':
            name = request.form['name']
            department = request.form['department']
            division = request.form['division']
            comment = request.form['comment']
            work_done_list = request.form.getlist('work_done[]')
            date_list = request.form.getlist('date[]')
            status_list = request.form.getlist('status[]')
            activity_list = request.form.getlist('Activity[]')
            recommendation_list = request.form.getlist('recommendation[]')

            conn = get_db_connection()
            cursor = conn.cursor()
            current_week = get_current_week_sheet_name()

            for i in range(len(work_done_list)):
                entry = {
                    'Username': username,
                    'Name': name,
                    'Department': department,
                    'Division': division,
                    'Work Done': work_done_list[i],
                    'Start Date': date_list[i],
                    'Status': status_list[i],
                    'Activity': activity_list[i],
                    'Recommendation': recommendation_list[i],
                    'Additional Approval(if any)': comment
                }
                cursor.execute('''INSERT INTO Feedback 
                    (user_ID, Dept_ID, Div_ID, activity, work_done, start_date, status, 
                     recommendation, ecop_approval, week, last_update) 
                    VALUES ((SELECT id FROM users WHERE username = %s), 
                            (SELECT Dept_ID FROM Department WHERE Name = %s), 
                            (SELECT Div_ID FROM Division WHERE Name = %s), 
                            %s, %s, %s, %s, %s, %s, %s, %s)''',
                    (entry['Username'], entry['Department'], entry['Division'], entry['Activity'],
                     entry['Work Done'], entry['Start Date'], entry['Status'], entry['Recommendation'],
                     entry['Additional Approval(if any)'], current_week, None))
                entry['ID'] = cursor.lastrowid
                save_to_excel(entry)

            conn.commit()
            cursor.close()
            conn.close()
            return redirect(url_for('submissions'))
        
        return render_template('form_multi.html', 
                             full_name=user_data['full_name'], 
                             department=user_data['dept_name'], 
                             division=user_data['div_name'])

    @app.route('/submissions')
    @login_required
    def submissions():
        q = request.args.get('q', '').lower()
        is_admin = session.get('is_admin', False)
        username = session.get('username')
        entries = read_all_entries(username=None if is_admin else username)
        df = pd.DataFrame(entries)

        if 'Start Date' in df.columns:
            df = df.sort_values(by='Start Date', ascending=False)
        
        if q:
            if is_admin:
                df = df[df.apply(lambda row: q in str(row).lower(), axis=1)]
            else:
                df = df[
                    df['Start Date'].astype(str).str.lower().str.contains(q) |
                    df['Activity'].astype(str).str.lower().str.contains(q)
                ]
        return render_template('submissions.html', data=df.to_dict(orient='records'), is_admin=is_admin)

    @app.route('/user_profiles')
    @admin_required
    def user_profiles():
        conn = get_db_connection()
        cursor = conn.cursor()
        
        cursor.execute("""
            SELECT id, username, CONCAT(Fname, ' ', Lname) AS full_name, is_ldap, is_admin
            FROM users
        """)

        users = cursor.fetchall()
        
        cursor.close()
        conn.close()

        return render_template('user_profiles.html', users=users)

    @app.route('/download')
    @admin_required
    def download():
        if not session.get('is_admin', False):
            return "Unauthorized", 403
        if not os.path.exists(Config.EXCEL_FILE):
            return "Report file not found. Please submit some data first.", 404
        directory = os.path.abspath(os.path.dirname(Config.EXCEL_FILE))
        filename = os.path.basename(Config.EXCEL_FILE)
        current_sheet = get_current_week_sheet_name()
        return send_from_directory(
            directory=directory,
            path=filename,
            as_attachment=True,
            download_name=f"Weekly_Report_{current_sheet}.xlsx"
        )

    @app.route('/edit/<int:entry_id>', methods=['GET', 'POST'])
    @login_required
    def edit(entry_id):
        username = session.get('username')
        is_admin = session.get('is_admin', False)

        conn = get_db_connection()
        cursor = conn.cursor()

        cursor.execute('''
            SELECT f.*, u.username, d.Name AS dept_name, dv.Name AS div_name
            FROM Feedback f
            JOIN users u ON f.user_ID = u.id
            JOIN Department d ON f.Dept_ID = d.Dept_ID
            JOIN Division dv ON f.Div_ID = dv.Div_ID
            WHERE f.id = %s
        ''', (entry_id,))
        entry = cursor.fetchone()

        if not entry:
            flash('Entry not found.', 'danger')
            return redirect(url_for('submissions'))

        if not is_admin and entry['username'] != username:
            flash('You can only edit your own submissions.', 'danger')
            return redirect(url_for('submissions'))

        if request.method == 'POST':
            try:
                last_update_input = request.form.get('last_update')
                last_update_value = last_update_input if last_update_input.strip() else None

                updated_data = {
                    'Activity': request.form['Activity'],
                    'Work Done': request.form['work_done'],
                    'Start Date': request.form['date'],
                    'Status': request.form['status'],
                    'Recommendation': request.form['recommendation'],
                    'Additional Approval(if any)': request.form['comment'],
                    'last_update': last_update_value
                }
                if updated_data['last_update']:
                    cursor.execute('''
                        UPDATE Feedback SET
                            activity = %s,
                            work_done = %s,
                            start_date = %s,
                            status = %s,
                            recommendation = %s,
                            ecop_approval = %s,
                            last_update = %s
                        WHERE id = %s
                    ''', (
                        updated_data['Activity'],
                        updated_data['Work Done'],
                        updated_data['Start Date'],
                        updated_data['Status'],
                        updated_data['Recommendation'],
                        updated_data['Additional Approval(if any)'],
                        updated_data['last_update'],
                        entry_id
                    ))
                else:
                    cursor.execute('''
                        UPDATE Feedback SET
                            activity = %s,
                            work_done = %s,
                            start_date = %s,
                            status = %s,
                            recommendation = %s,
                            ecop_approval = %s,
                            last_update = NULL
                          WHERE id = %s
                    ''', (
                        updated_data['Activity'],
                        updated_data['Work Done'],
                        updated_data['Start Date'],
                        updated_data['Status'],
                        updated_data['Recommendation'],
                        updated_data['Additional Approval(if any)'],
                        entry_id
                    ))

                update_entry(entry_id, updated_data)

                conn.commit()
                flash('Submission updated successfully!', 'success')
                return redirect(url_for('submissions'))
            except Exception as e:
                conn.rollback()
                flash(f'Error updating submission: {str(e)}', 'danger')
            finally:
                cursor.close()
                conn.close()

            return redirect(url_for('submissions'))
        entry = {
            'ID': entry['id'],
            'Staff': entry['username'],
            'Activity': entry['activity'],
            'Work Done': entry['work_done'],
            'Start Date': entry['start_date'].strftime('%d-%m-%Y') if entry['start_date'] else '',
            'Last Update': entry['last_update'].strftime('%d-%m-%Y') if entry['last_update'] else '',
            'Status': entry['status'],
            'Recommendation': entry['recommendation'],
            'Additional Approval (if any)': entry['ecop_approval']
        }
        return render_template('edit.html', entry=entry)
    
    @app.route('/reset_password', methods=['GET', 'POST'])
    @login_required
    def reset_password():
        username = session.get('username')
        if request.method == 'POST':
            current_password = request.form['current_password']
            new_password = request.form['new_password']
            confirm_password = request.form['confirm_password']

            if new_password != confirm_password:
                flash('New passwords do not match.', 'error')
                return render_template('reset_password.html')

            conn = get_db_connection()
            cursor = conn.cursor()
            cursor.execute("SELECT password, is_ldap FROM users WHERE username = %s", (username,))
            user = cursor.fetchone()

            if user:
                if user['is_ldap']:
                    flash('LDAP users cannot change passwords from this app.', 'warning')
                    return redirect(url_for('form_page'))
                if bcrypt.checkpw(current_password.encode(), user['password'].encode()):
                    hashed = bcrypt.hashpw(new_password.encode(), bcrypt.gensalt()).decode()
                    cursor.execute("UPDATE users SET password = %s WHERE username = %s", (hashed, username))
                    conn.commit()
                    flash('Password updated successfully.', 'success')
                else:
                    flash('Current password is incorrect.', 'error')
            else:
                flash('User not found.', 'error')
            cursor.close()
            conn.close()
        return render_template('reset_password.html', username=username)

    @app.route('/admin/reset_password/<username>', methods=['GET', 'POST'])
    @admin_required
    def admin_reset_password(username):
        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute("SELECT * FROM users WHERE username = %s", (username,))
        user = cur.fetchone()

        if not user:
            flash("User not found.", "danger")
            return redirect(url_for('user_profiles'))

        if user['is_ldap']:
            flash("Cannot reset password for LDAP user.", "warning")
            return redirect(url_for('user_profiles'))

        if request.method == 'POST':
            new_password = request.form['new_password']
            confirm_password = request.form['confirm_password']
            admin_action_password = request.form['admin_action_password']

            if admin_action_password != Config.ADMIN_ACTION_PASSWORD:
                flash("Invalid admin action password.", "danger")
                return redirect(request.url)

            if new_password != confirm_password:
                flash("Passwords do not match.", "danger")
                return redirect(request.url)

            if len(new_password) < 5 or not any(c.isdigit() for c in new_password):
                flash("Password must be at least 5 characters long and include a number.", "danger")
                return redirect(request.url)

            hashed_password = bcrypt.hashpw(new_password.encode('utf-8'), bcrypt.gensalt())
            cur.execute("UPDATE users SET password = %s WHERE username = %s", (hashed_password, username))
            conn.commit()
            cur.close()
            conn.close()

            flash("Password reset successfully.", "success")
            return redirect(url_for('user_profiles'))

        return render_template('admin_reset_password.html', username=username)

    @app.route('/logout')
    def logout():
        session.clear()
        flash('Logged out successfully.', 'info')
        return redirect(url_for('login'))