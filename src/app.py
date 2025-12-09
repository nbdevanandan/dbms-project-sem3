from flask import Flask, render_template, request, redirect, url_for, session, flash, jsonify
from functools import wraps
import database as db

app = Flask(__name__)
app.secret_key = 'your-secret-key-change-this-in-production'

def login_required(f):
    """Decorator to require login"""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated_function

def role_required(*allowed_roles):
    """Decorator to require specific role(s)"""
    def decorator(f):
        @wraps(f)
        def decorated_function(*args, **kwargs):
            if 'user_id' not in session:
                return redirect(url_for('login'))
            if session.get('role_name') not in allowed_roles:
                flash('Access denied. Insufficient permissions.', 'error')
                return redirect(url_for('dashboard'))
            return f(*args, **kwargs)
        return decorated_function
    return decorator

@app.route('/')
def index():
    """Redirect to login"""
    return redirect(url_for('login'))

@app.route('/login', methods=['GET', 'POST'])
def login():
    """Login page"""
    if request.method == 'POST':
        person_id = request.form.get('person_id', '').strip()
        password = request.form.get('password', '').strip()
        
        if not person_id or not password:
            flash('Person ID and password are required', 'error')
            return render_template('login.html')
        
        # Debug: Check if user exists first
        conn = db.get_db_connection()
        if conn:
            cur = conn.cursor(cursor_factory=db.RealDictCursor)
            cur.execute("SELECT person_id, role_id FROM person WHERE person_id = %s", (person_id,))
            user_check = cur.fetchone()
            conn.close()
            
            if not user_check:
                flash(f'User not found: {person_id}', 'error')
                return render_template('login.html')
            else:
                flash(f'User found in database: {person_id}', 'info')
        
        user = db.authenticate_user(person_id, password)
        if user:
            session['user_id'] = user['person_id']
            session['role_name'] = user['role_name']
            session['name'] = f"{user['first_name']} {user['last_name']}"
            return redirect(url_for('dashboard'))
        else:
            # More detailed error message
            flash(f'Authentication failed for user: {person_id}. Password incorrect.', 'error')
            flash('Check console/logs for detailed debug information.', 'warning')
    
    return render_template('login.html')

@app.route('/logout')
def logout():
    """Logout"""
    session.clear()
    return redirect(url_for('login'))

@app.route('/dashboard')
@login_required
def dashboard():
    """Main dashboard - redirects based on role"""
    role = session.get('role_name')
    
    if role == 'administrator':
        return redirect(url_for('admin_dashboard'))
    elif role == 'registrar':
        return redirect(url_for('registrar_dashboard'))
    elif role == 'finance_department':
        return redirect(url_for('finance_dashboard'))
    elif role == 'student':
        return redirect(url_for('student_dashboard'))
    elif role and 'department' in role.lower():
        return redirect(url_for('department_dashboard'))
    else:
        # Fallback to student dashboard for unknown roles
        flash('Unknown role, redirecting to student dashboard', 'error')
        return redirect(url_for('student_dashboard'))

# Administrator routes
@app.route('/admin/dashboard')
@login_required
@role_required('administrator')
def admin_dashboard():
    """Administrator main dashboard"""
    return render_template('admin/dashboard.html')

@app.route('/admin/add-person', methods=['GET', 'POST'])
@login_required
@role_required('administrator', 'registrar')
def add_person_page():
    """Add student or faculty"""
    if request.method == 'POST':
        person_id = request.form.get('person_id', '').strip()
        first_name = request.form.get('first_name', '').strip()
        middle_name = request.form.get('middle_name', '').strip() or None
        last_name = request.form.get('last_name', '').strip()
        personal_email = request.form.get('personal_email', '').strip() or None
        phone_number = request.form.get('phone_number', '').strip() or None
        join_date = request.form.get('join_date')
        password = request.form.get('password', '').strip()
        role_id = request.form.get('role_id')
        is_student = request.form.get('is_student') == 'on'
        
        # Validate person_id
        if not person_id:
            flash('Person ID is required', 'error')
            roles = db.get_all_roles()
            fee_slabs = db.get_all_fee_slabs()
            student_role = next((r for r in roles if r['name'] == 'student'), None)
            student_role_id = student_role['role_id'] if student_role else None
            return render_template('admin/add_person.html', roles=roles, fee_slabs=fee_slabs, student_role_id=student_role_id)
        
        # Validate password
        if not password or password.strip() == '':
            flash('Password is required', 'error')
            roles = db.get_all_roles()
            fee_slabs = db.get_all_fee_slabs()
            student_role = next((r for r in roles if r['name'] == 'student'), None)
            student_role_id = student_role['role_id'] if student_role else None
            return render_template('admin/add_person.html', roles=roles, fee_slabs=fee_slabs, student_role_id=student_role_id)
        
        # Convert empty strings to None for optional fields
        if personal_email and personal_email.strip() == '':
            personal_email = None
        if phone_number and phone_number.strip() == '':
            phone_number = None
        
        # Convert role_id to int if it exists
        if role_id:
            try:
                role_id = int(role_id)
            except (ValueError, TypeError):
                role_id = None
        
        # Convert numeric fields - empty strings to None, otherwise convert to appropriate type
        semester = request.form.get('semester')
        if semester and semester.strip():
            try:
                semester = int(semester)
            except (ValueError, TypeError):
                semester = None
        else:
            semester = None
            
        cgpa = request.form.get('cgpa')
        if cgpa and cgpa.strip():
            try:
                cgpa = float(cgpa)
            except (ValueError, TypeError):
                cgpa = None
        else:
            cgpa = None
            
        degree = request.form.get('degree')
        if degree and degree.strip() == '':
            degree = None
            
        course = request.form.get('course')
        if course and course.strip() == '':
            course = None
            
        fee_slab = request.form.get('fee_slab')
        if fee_slab and fee_slab.strip():
            try:
                fee_slab = int(fee_slab)
            except (ValueError, TypeError):
                fee_slab = None
        else:
            fee_slab = None
        
        success, message = db.add_person(
            person_id, first_name, middle_name, last_name, personal_email,
            phone_number, join_date, password, role_id, is_student,
            semester, cgpa, degree, course, fee_slab
        )
        
        if success:
            flash(message, 'success')
            return redirect(url_for('add_person_page'))
        else:
            flash(message, 'error')
    
    roles = db.get_all_roles()
    fee_slabs = db.get_all_fee_slabs()
    # Find student role_id
    student_role = next((r for r in roles if r['name'] == 'student'), None)
    student_role_id = student_role['role_id'] if student_role else None
    return render_template('admin/add_person.html', roles=roles, fee_slabs=fee_slabs, student_role_id=student_role_id)

@app.route('/admin/registrar-endorsement')
@login_required
@role_required('administrator', 'registrar')
def registrar_endorsement():
    """Registrar endorsement page"""
    students = db.get_students_without_registrar_endorsement()
    return render_template('admin/registrar_endorsement.html', students=students)

@app.route('/admin/student-info/<roll_number>')
@login_required
@role_required('administrator', 'registrar')
def student_info(roll_number):
    """Get student information"""
    student = db.get_student_info(roll_number)
    courses = db.get_student_courses_for_registrar(roll_number)
    return render_template('admin/student_info.html', student=student, courses=courses)

@app.route('/admin/toggle-registrar-endorsement', methods=['POST'])
@login_required
@role_required('administrator', 'registrar')
def toggle_registrar_endorsement():
    """Toggle registrar endorsement"""
    roll_number = request.form.get('roll_number')
    course_id = request.form.get('course_id')
    value = request.form.get('value') == 'true'
    success = db.toggle_registrar_endorsement(roll_number, course_id, value)
    if success:
        return jsonify({'success': True})
    return jsonify({'success': False}), 400

# Registrar routes
@app.route('/registrar/dashboard')
@login_required
@role_required('registrar')
def registrar_dashboard():
    """Registrar main dashboard"""
    return render_template('registrar/dashboard.html')

# Finance Department routes
@app.route('/finance/dashboard')
@login_required
@role_required('finance_department')
def finance_dashboard():
    """Finance department dashboard"""
    students = db.get_all_students_payment_info()
    return render_template('finance/dashboard.html', students=students)

@app.route('/finance/update-payment', methods=['POST'])
@login_required
@role_required('finance_department')
def update_payment():
    """Update payment status"""
    roll_number = request.form.get('roll_number')
    payment_status = request.form.get('payment_status') == 'true'
    
    success = db.update_payment_status(roll_number, payment_status)
    if success:
        return jsonify({'success': True})
    return jsonify({'success': False}), 400

@app.route('/finance/endorsements/<roll_number>')
@login_required
@role_required('finance_department')
def finance_endorsements(roll_number):
    """View and manage financial endorsements for a student"""
    courses = db.get_students_financial_endorsements(roll_number)
    student = db.get_student_info(roll_number)
    return render_template('finance/endorsements.html', courses=courses, student=student)

@app.route('/finance/toggle-endorsement', methods=['POST'])
@login_required
@role_required('finance_department')
def toggle_financial_endorsement():
    """Toggle financial endorsement"""
    roll_number = request.form.get('roll_number')
    course_id = request.form.get('course_id')
    value = request.form.get('value') == 'true'
    
    success = db.toggle_financial_endorsement(roll_number, course_id, value)
    if success:
        return jsonify({'success': True})
    return jsonify({'success': False}), 400

# Department Faculty routes
@app.route('/department/dashboard')
@login_required
def department_dashboard():
    """Department faculty dashboard"""
    role_name = session.get('role_name')
    if 'department' not in role_name.lower():
        flash('Access denied', 'error')
        return redirect(url_for('dashboard'))
    
    department_role_id = db.get_department_role_id(role_name)
    if not department_role_id:
        flash('Department role not found', 'error')
        return redirect(url_for('dashboard'))
    
    students = db.get_students_for_department(department_role_id)
    return render_template('department/dashboard.html', students=students, role_name=role_name)

@app.route('/department/add-course', methods=['GET', 'POST'])
@login_required
def add_course_page():
    """Add course to department"""
    role_name = session.get('role_name')
    if 'department' not in role_name.lower():
        flash('Access denied', 'error')
        return redirect(url_for('dashboard'))
    
    department_role_id = db.get_department_role_id(role_name)
    
    if request.method == 'POST':
        course_id = request.form.get('course_id')
        course_name = request.form.get('course_name')
        credits = request.form.get('credits')
        
        success, message = db.add_course(course_id, course_name, credits, department_role_id)
        if success:
            flash(message, 'success')
            return redirect(url_for('add_course_page'))
        else:
            flash(message, 'error')
    
    return render_template('department/add_course.html')

@app.route('/department/toggle-endorsement', methods=['POST'])
@login_required
def toggle_department_endorsement():
    """Toggle department endorsement"""
    roll_number = request.form.get('roll_number')
    course_id = request.form.get('course_id')
    value = request.form.get('value') == 'true'
    
    success = db.toggle_department_endorsement(roll_number, course_id, value)
    if success:
        return jsonify({'success': True})
    return jsonify({'success': False}), 400

# Student routes
@app.route('/student/dashboard')
@login_required
@role_required('student')
def student_dashboard():
    """Student dashboard"""
    roll_number = session.get('user_id')
    courses = db.get_student_courses(roll_number)
    return render_template('student/dashboard.html', courses=courses)

@app.route('/student/update-details', methods=['GET', 'POST'])
@login_required
@role_required('student')
def update_personal_details():
    """Update personal details"""
    roll_number = session.get('user_id')
    
    if request.method == 'POST':
        first_name = request.form.get('first_name')
        middle_name = request.form.get('middle_name') or None
        last_name = request.form.get('last_name')
        personal_email = request.form.get('personal_email')
        phone_number = request.form.get('phone_number')
        
        success, message = db.update_student_personal_details(
            roll_number, first_name, middle_name, last_name, personal_email, phone_number
        )
        if success:
            flash(message, 'success')
        else:
            flash(message, 'error')
        return redirect(url_for('update_personal_details'))
    
    student = db.get_student_info(roll_number)
    return render_template('student/update_details.html', student=student)

@app.route('/student/select-courses', methods=['GET', 'POST'])
@login_required
@role_required('student')
def select_courses():
    """Select courses to enroll in"""
    roll_number = session.get('user_id')
    
    if request.method == 'POST':
        course_id = request.form.get('course_id')
        success, message = db.enroll_student_in_course(roll_number, course_id)
        if success:
            flash(message, 'success')
        else:
            flash(message, 'error')
        return redirect(url_for('select_courses'))
    
    courses = db.get_available_courses_for_student(roll_number)
    enrolled_courses = [c['course_id'] for c in db.get_student_courses(roll_number)]
    return render_template('student/select_courses.html', courses=courses, enrolled_courses=enrolled_courses)

if __name__ == '__main__':
    app.run(debug=True)

