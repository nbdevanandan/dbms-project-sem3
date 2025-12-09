import psycopg2
from psycopg2.extras import RealDictCursor
import hashlib
import secrets

# Database configuration
DB_CONFIG = {
    'host': 'localhost',
    'database': 'dbms',
    'user': 'postgres',
    'password': 'postgres'
}

def get_db_connection():
    """Create and return a database connection"""
    try:
        conn = psycopg2.connect(**DB_CONFIG)
        return conn
    except psycopg2.Error as e:
        print(f"Database connection error: {e}")
        return None

def hash_password(password, salt=None):
    """Hash password with salt"""
    # Ensure password is a string
    if not isinstance(password, str):
        password = str(password)
    
    # Generate salt if not provided
    if salt is None:
        salt = secrets.token_hex(16)
    else:
        # Ensure salt is a string
        if not isinstance(salt, str):
            salt = str(salt)
    
    # Hash the password
    password_hash = hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), salt.encode('utf-8'), 100000)
    return salt, password_hash.hex()

def verify_password(password, salt, stored_hash):
    """Verify password against stored hash"""
    if not password or not salt or not stored_hash:
        return False
    
    # Ensure password is a string
    if not isinstance(password, str):
        password = str(password)
    
    # Hash the password with the provided salt
    _, computed_hash = hash_password(password, salt)
    return computed_hash == stored_hash

# Authentication functions
def authenticate_user(person_id, password):
    """Authenticate user and return user info with role"""
    conn = get_db_connection()
    if not conn:
        return None
    
    try:
        # Strip person_id to handle any whitespace
        person_id = person_id.strip() if person_id else person_id
        
        cur = conn.cursor(cursor_factory=RealDictCursor)
        cur.execute("""
            SELECT p.person_id, p.password_hash, p.role_id, r.name as role_name,
                   p.first_name, p.last_name
            FROM person p
            JOIN roles r ON p.role_id = r.role_id
            WHERE p.person_id = %s
        """, (person_id,))
        user = cur.fetchone()
        
        if not user:
            print(f"User not found: {person_id}")
            return None
        
        # Extract salt (first 32 chars) and hash (rest)
        stored_hash = user['password_hash']
        if not stored_hash:
            print(f"No password hash found for user: {person_id}")
            return None
            
        if len(stored_hash) < 96:  # Should be 32 (salt) + 64 (hash) = 96
            print(f"Invalid password hash length for user {person_id}: {len(stored_hash)} (expected 96)")
            return None
        
        salt = stored_hash[:32]
        hash_part = stored_hash[32:]
        
        # Ensure password is a string and strip whitespace
        if not isinstance(password, str):
            password = str(password)
        password = password.strip()
        
        
        if verify_password(password, salt, hash_part):
            print(f"  ✓ Password verification successful")
            return dict(user)
        else:
            print(f"  ✗ Password verification failed for user: {person_id}")
            # Additional debug: test if password matches when re-hashed
            test_salt, test_hash = hash_password(password, salt)
            print(f"  Test hash computed: {test_hash[:20]}...")
            print(f"  Stored hash: {hash_part[:20]}...")
            print(f"  Hashes match: {test_hash == hash_part}")
        return None
    except psycopg2.Error as e:
        print(f"Authentication error: {e}")
        return None
    finally:
        conn.close()

# Administrator functions
def add_person(person_id, first_name, middle_name, last_name, personal_email, 
               phone_number, join_date, password, role_id, is_student=False, 
               semester=None, cgpa=None, degree=None, course=None, fee_slab=None):
    """Add a new person (student or faculty)
    For students: minimal details (email and phone can be NULL initially)
    For faculty: full details required
    """
    conn = get_db_connection()
    if not conn:
        return False, "Database connection failed"
    
    try:
        # Validate and normalize person_id
        if not person_id:
            return False, "Person ID is required"
        
        # Ensure person_id is a string and strip whitespace
        if not isinstance(person_id, str):
            person_id = str(person_id)
        person_id = person_id.strip()
        
        if not person_id:
            return False, "Person ID cannot be empty"
        
        # Validate password
        if not password:
            return False, "Password is required"
        
        # Ensure password is a string and strip whitespace
        if not isinstance(password, str):
            password = str(password)
        password = password.strip()
        
        if not password:
            return False, "Password cannot be empty"
        
        cur = conn.cursor()
        # Hash the password - this will generate salt and hash
        salt, password_hash = hash_password(password)
        full_hash = salt + password_hash

        # For students, email and phone can be NULL initially (minimal details)
        # For faculty, all details are required
        if is_student:
            # Students can be added with minimal details
            cur.execute("""
                INSERT INTO person (person_id, first_name, middle_name, last_name, 
                                  personal_email, phone_number, join_date, password_hash, role_id)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
            """, (person_id, first_name, middle_name, last_name, personal_email, 
                  phone_number, join_date, full_hash, role_id))
        else:
            # Faculty must have all details
            if not personal_email or not phone_number:
                return False, "Faculty must have email and phone number"
            cur.execute("""
                INSERT INTO person (person_id, first_name, middle_name, last_name, 
                                  personal_email, phone_number, join_date, password_hash, role_id)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
            """, (person_id, first_name, middle_name, last_name, personal_email, 
                  phone_number, join_date, full_hash, role_id))
        
        # If student, insert into student table
        if is_student and fee_slab:
            cur.execute("""
                INSERT INTO student (roll_number, semester, cgpa, degree, course, fee_slab)
                VALUES (%s, %s, %s, %s, %s, %s)
            """, (person_id, semester, cgpa, degree, course, fee_slab))
        
        conn.commit()
        return True, "Person added successfully"
    except psycopg2.IntegrityError as e:
        conn.rollback()
        return False, f"Integrity error: {str(e)}"
    except psycopg2.Error as e:
        conn.rollback()
        return False, f"Database error: {str(e)}"
    finally:
        conn.close()

def is_student_details_complete(roll_number):
    """Check if student has completed all required personal details"""
    conn = get_db_connection()
    if not conn:
        return False
    
    try:
        cur = conn.cursor(cursor_factory=RealDictCursor)
        cur.execute("""
            SELECT personal_email, phone_number, first_name, last_name
            FROM person
            WHERE person_id = %s
        """, (roll_number,))
        person = cur.fetchone()
        
        if not person:
            return False
        
        # Check if all required fields are filled
        return (person['personal_email'] is not None and 
                person['personal_email'].strip() != '' and
                person['phone_number'] is not None and
                person['phone_number'].strip() != '' and
                person['first_name'] is not None and
                person['first_name'].strip() != '' and
                person['last_name'] is not None and
                person['last_name'].strip() != '')
    except psycopg2.Error as e:
        print(f"Error checking student details: {e}")
        return False
    finally:
        conn.close()

def get_students_without_registrar_endorsement():
    """Get all students who don't have registrar endorsement for any course
    Only returns students who have completed their personal details
    """
    conn = get_db_connection()
    if not conn:
        return []
    
    try:
        cur = conn.cursor(cursor_factory=RealDictCursor)
        cur.execute("""
            SELECT DISTINCT s.roll_number, p.first_name, p.middle_name, p.last_name,
                   p.personal_email, p.phone_number, p.join_date,
                   s.semester, s.cgpa, s.degree, s.course, s.fee_slab
            FROM student s
            JOIN person p ON s.roll_number = p.person_id
            WHERE EXISTS (
                SELECT 1 FROM course_endorsement ce
                WHERE ce.roll_number = s.roll_number
                AND ce.registrar_endorsement = FALSE
            )
            AND p.personal_email IS NOT NULL 
            AND p.personal_email != ''
            AND p.phone_number IS NOT NULL 
            AND p.phone_number != ''
            AND p.first_name IS NOT NULL 
            AND p.first_name != ''
            AND p.last_name IS NOT NULL 
            AND p.last_name != ''
            ORDER BY s.roll_number
        """)
        return cur.fetchall()
    except psycopg2.Error as e:
        print(f"Error fetching students: {e}")
        return []
    finally:
        conn.close()

def toggle_registrar_endorsement(roll_number, course_id, value):
    """Toggle registrar endorsement for a student-course combination"""
    conn = get_db_connection()
    if not conn:
        return False
    
    try:
        cur = conn.cursor()
        cur.execute("""
            UPDATE course_endorsement
            SET registrar_endorsement = %s
            WHERE roll_number = %s AND course_id = %s
        """, (value, roll_number, course_id))
        conn.commit()
        return cur.rowcount > 0
    except psycopg2.Error as e:
        conn.rollback()
        print(f"Error updating endorsement: {e}")
        return False
    finally:
        conn.close()

def get_student_courses(roll_number):
    """Get all courses for a student with their endorsement status"""
    conn = get_db_connection()
    if not conn:
        return []
    
    try:
        cur = conn.cursor(cursor_factory=RealDictCursor)
        cur.execute("""
            SELECT ce.course_id, c.course_name, ce.student_endorsement,
                   ce.department_endorsement, ce.financial_endorsement,
                   ce.registrar_endorsement,
                   (ce.student_endorsement AND ce.department_endorsement 
                    AND ce.financial_endorsement AND ce.registrar_endorsement) as added_to_class
            FROM course_endorsement ce
            JOIN course c ON ce.course_id = c.course_id
            WHERE ce.roll_number = %s
            ORDER BY c.course_name
        """, (roll_number,))
        return cur.fetchall()
    except psycopg2.Error as e:
        print(f"Error fetching student courses: {e}")
        return []
    finally:
        conn.close()

# Finance Department functions
def get_all_students_payment_info():
    """Get all students with their fee slab and payment status"""
    conn = get_db_connection()
    if not conn:
        return []
    
    try:
        cur = conn.cursor(cursor_factory=RealDictCursor)
        cur.execute("""
            SELECT s.roll_number, p.first_name, p.last_name, s.fee_slab, 
                   fd.fee_amount, s.payment_status
            FROM student s
            JOIN person p ON s.roll_number = p.person_id
            JOIN fee_details fd ON s.fee_slab = fd.fee_slab
            ORDER BY s.roll_number
        """)
        return cur.fetchall()
    except psycopg2.Error as e:
        print(f"Error fetching payment info: {e}")
        return []
    finally:
        conn.close()

def update_payment_status(roll_number, payment_status):
    """Update payment status for a student"""
    conn = get_db_connection()
    if not conn:
        return False
    
    try:
        cur = conn.cursor()
        cur.execute("""
            UPDATE student
            SET payment_status = %s
            WHERE roll_number = %s
        """, (payment_status, roll_number))
        conn.commit()
        return cur.rowcount > 0
    except psycopg2.Error as e:
        conn.rollback()
        print(f"Error updating payment status: {e}")
        return False
    finally:
        conn.close()

def toggle_financial_endorsement(roll_number, course_id, value):
    """Toggle financial endorsement for a student-course combination"""
    conn = get_db_connection()
    if not conn:
        return False
    
    try:
        cur = conn.cursor()
        cur.execute("""
            UPDATE course_endorsement
            SET financial_endorsement = %s
            WHERE roll_number = %s AND course_id = %s
        """, (value, roll_number, course_id))
        conn.commit()
        return cur.rowcount > 0
    except psycopg2.Error as e:
        conn.rollback()
        print(f"Error updating endorsement: {e}")
        return False
    finally:
        conn.close()

def get_students_financial_endorsements(roll_number):
    """Get all courses for a student that need financial endorsement"""
    conn = get_db_connection()
    if not conn:
        return []
    
    try:
        cur = conn.cursor(cursor_factory=RealDictCursor)
        cur.execute("""
            SELECT ce.course_id, c.course_name, ce.financial_endorsement
            FROM course_endorsement ce
            JOIN course c ON ce.course_id = c.course_id
            WHERE ce.roll_number = %s
            ORDER BY c.course_name
        """, (roll_number,))
        return cur.fetchall()
    except psycopg2.Error as e:
        print(f"Error fetching endorsements: {e}")
        return []
    finally:
        conn.close()

# Department Faculty functions
def add_course(course_id, course_name, credits, role_required):
    """Add a new course"""
    conn = get_db_connection()
    if not conn:
        return False, "Database connection failed"
    
    try:
        cur = conn.cursor()
        cur.execute("""
            INSERT INTO course (course_id, course_name, credits, role_required)
            VALUES (%s, %s, %s, %s)
        """, (course_id, course_name, credits, role_required))
        conn.commit()
        return True, "Course added successfully"
    except psycopg2.IntegrityError as e:
        conn.rollback()
        return False, f"Integrity error: {str(e)}"
    except psycopg2.Error as e:
        conn.rollback()
        return False, f"Database error: {str(e)}"
    finally:
        conn.close()

def get_department_role_id(role_name):
    """Get role_id for a department role"""
    conn = get_db_connection()
    if not conn:
        return None
    
    try:
        cur = conn.cursor()
        cur.execute("SELECT role_id FROM roles WHERE name = %s", (role_name,))
        result = cur.fetchone()
        return result[0] if result else None
    except psycopg2.Error as e:
        print(f"Error fetching role: {e}")
        return None
    finally:
        conn.close()

def get_students_for_department(department_role_id):
    """Get students who applied for courses in a department"""
    conn = get_db_connection()
    if not conn:
        return []
    
    try:
        cur = conn.cursor(cursor_factory=RealDictCursor)
        cur.execute("""
            SELECT DISTINCT ce.roll_number, p.first_name, p.last_name,
                   s.semester, s.cgpa, ce.course_id, c.course_name,
                   ce.department_endorsement
            FROM course_endorsement ce
            JOIN course c ON ce.course_id = c.course_id
            JOIN student s ON ce.roll_number = s.roll_number
            JOIN person p ON s.roll_number = p.person_id
            WHERE c.role_required = %s
            AND s.semester >= 2
            ORDER BY ce.course_id, ce.roll_number
        """, (department_role_id,))
        return cur.fetchall()
    except psycopg2.Error as e:
        print(f"Error fetching department students: {e}")
        return []
    finally:
        conn.close()

def toggle_department_endorsement(roll_number, course_id, value):
    """Toggle department endorsement for a student-course combination"""
    conn = get_db_connection()
    if not conn:
        return False
    
    try:
        cur = conn.cursor()
        cur.execute("""
            UPDATE course_endorsement
            SET department_endorsement = %s
            WHERE roll_number = %s AND course_id = %s
        """, (value, roll_number, course_id))
        conn.commit()
        return cur.rowcount > 0
    except psycopg2.Error as e:
        conn.rollback()
        print(f"Error updating endorsement: {e}")
        return False
    finally:
        conn.close()

# Student functions
def update_student_personal_details(roll_number, first_name, middle_name, last_name,
                                   personal_email, phone_number):
    """Update student personal details"""
    conn = get_db_connection()
    if not conn:
        return False, "Database connection failed"
    
    try:
        cur = conn.cursor()
        cur.execute("""
            UPDATE person
            SET first_name = %s, middle_name = %s, last_name = %s,
                personal_email = %s, phone_number = %s
            WHERE person_id = %s
        """, (first_name, middle_name, last_name, personal_email, phone_number, roll_number))
        conn.commit()
        return True, "Details updated successfully"
    except psycopg2.IntegrityError as e:
        conn.rollback()
        return False, f"Integrity error: {str(e)}"
    except psycopg2.Error as e:
        conn.rollback()
        return False, f"Database error: {str(e)}"
    finally:
        conn.close()

def get_available_courses_for_student(roll_number):
    """Get courses available for a student to enroll in"""
    conn = get_db_connection()
    if not conn:
        return []
    
    try:
        cur = conn.cursor(cursor_factory=RealDictCursor)
        # Get student's current semester to filter courses
        cur.execute("SELECT semester FROM student WHERE roll_number = %s", (roll_number,))
        student = cur.fetchone()
        if not student:
            return []
        
        # Get all courses (students can see all courses, enrollment creates endorsement)
        cur.execute("""
            SELECT c.course_id, c.course_name, c.credits, r.name as department
            FROM course c
            JOIN roles r ON c.role_required = r.role_id
            ORDER BY c.course_name
        """)
        return cur.fetchall()
    except psycopg2.Error as e:
        print(f"Error fetching courses: {e}")
        return []
    finally:
        conn.close()

def enroll_student_in_course(roll_number, course_id):
    """Enroll student in a course (create course_endorsement entry)"""
    conn = get_db_connection()
    if not conn:
        return False, "Database connection failed"
    
    try:
        cur = conn.cursor()
        # Check if already enrolled
        cur.execute("""
            SELECT 1 FROM course_endorsement
            WHERE roll_number = %s AND course_id = %s
        """, (roll_number, course_id))
        if cur.fetchone():
            return False, "Already enrolled in this course"
        
        # Create enrollment with student_endorsement = True
        cur.execute("""
            INSERT INTO course_endorsement (course_id, roll_number, student_endorsement)
            VALUES (%s, %s, TRUE)
        """, (course_id, roll_number))
        conn.commit()
        return True, "Enrolled successfully"
    except psycopg2.IntegrityError as e:
        conn.rollback()
        return False, f"Integrity error: {str(e)}"
    except psycopg2.Error as e:
        conn.rollback()
        return False, f"Database error: {str(e)}"
    finally:
        conn.close()

def get_student_info(roll_number):
    """Get complete student information"""
    conn = get_db_connection()
    if not conn:
        return None
    
    try:
        cur = conn.cursor(cursor_factory=RealDictCursor)
        cur.execute("""
            SELECT s.roll_number, p.person_id, p.first_name, p.middle_name, p.last_name,
                   p.personal_email, p.phone_number, p.join_date,
                   s.semester, s.cgpa, s.degree, s.course, s.fee_slab, s.payment_status
            FROM person p
            JOIN student s ON p.person_id = s.roll_number
            WHERE p.person_id = %s
        """, (roll_number,))
        return cur.fetchone()
    except psycopg2.Error as e:
        print(f"Error fetching student info: {e}")
        return None
    finally:
        conn.close()

def get_all_roles():
    """Get all roles"""
    conn = get_db_connection()
    if not conn:
        return []
    
    try:
        cur = conn.cursor(cursor_factory=RealDictCursor)
        cur.execute("SELECT role_id, name FROM roles ORDER BY name")
        return cur.fetchall()
    except psycopg2.Error as e:
        print(f"Error fetching roles: {e}")
        return []
    finally:
        conn.close()

def get_all_fee_slabs():
    """Get all fee slabs"""
    conn = get_db_connection()
    if not conn:
        return []
    
    try:
        cur = conn.cursor(cursor_factory=RealDictCursor)
        cur.execute("SELECT fee_slab, fee_amount FROM fee_details ORDER BY fee_slab")
        return cur.fetchall()
    except psycopg2.Error as e:
        print(f"Error fetching fee slabs: {e}")
        return []
    finally:
        conn.close()

def get_student_courses_for_registrar(roll_number):
    """Get all courses for a student for registrar view"""
    conn = get_db_connection()
    if not conn:
        return []
    
    try:
        cur = conn.cursor(cursor_factory=RealDictCursor)
        cur.execute("""
            SELECT ce.course_id, c.course_name, ce.registrar_endorsement
            FROM course_endorsement ce
            JOIN course c ON ce.course_id = c.course_id
            WHERE ce.roll_number = %s
            ORDER BY c.course_name
        """, (roll_number,))
        return cur.fetchall()
    except psycopg2.Error as e:
        print(f"Error fetching courses: {e}")
        return []
    finally:
        conn.close()

