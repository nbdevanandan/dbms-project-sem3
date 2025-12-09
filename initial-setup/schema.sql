CREATE TABLE roles (
    role_id SMALLSERIAL PRIMARY KEY,
    name VARCHAR(50) UNIQUE
);

CREATE TABLE person (
    person_id VARCHAR(20) PRIMARY KEY,
    first_name VARCHAR(50) NOT NULL,
    middle_name VARCHAR(50),
    last_name VARCHAR(50),
    personal_email VARCHAR(100) UNIQUE,
    phone_number CHAR(10) UNIQUE,
    join_date DATE,
    password_hash VARCHAR(255),
    role_id SMALLINT,
    FOREIGN KEY (role_id) REFERENCES roles(role_id)
);

CREATE TABLE fee_details (
    fee_slab SMALLINT PRIMARY KEY,
    fee_amount INTEGER NOT NULL UNIQUE
);

CREATE TABLE student (
    roll_number VARCHAR(20) PRIMARY KEY,
    semester SMALLINT,
    cgpa NUMERIC(5,3),
    degree VARCHAR(20),
    course VARCHAR(20),
    fee_slab SMALLINT,
    payment_status BOOLEAN DEFAULT FALSE,
    FOREIGN KEY (fee_slab) REFERENCES fee_details(fee_slab), 
    FOREIGN KEY (roll_number) REFERENCES person(person_id)
);

CREATE TABLE course (
    course_id VARCHAR(10) PRIMARY KEY,
    course_name VARCHAR(30),
    credits NUMERIC(5,3),
    role_required SMALLINT,
    FOREIGN KEY (role_required) REFERENCES  roles(role_id)
);

CREATE TABLE course_endorsement (
    course_id VARCHAR(10),
    roll_number VARCHAR(20),
    student_endorsement BOOLEAN DEFAULT FALSE,
    department_endorsement BOOLEAN DEFAULT FALSE,
    financial_endorsement BOOLEAN DEFAULT FALSE,
    registrar_endorsement BOOLEAN DEFAULT FALSE,
    PRIMARY KEY (course_id, roll_number),
    FOREIGN KEY (roll_number) REFERENCES student(roll_number),
    FOREIGN KEY (course_id) REFERENCES course(course_id)
);

-- Insert initial roles
INSERT INTO roles (name) VALUES 
    ('administrator'),
    ('registrar'),
    ('finance_department'),
    ('student'),
    ('math_department'),
    ('cs_department'),
    ('physics_department'),
    ('mechanical_department'),
    ('electrical_electronics_department'),
    ('student')
    ('chemistry_department');

-- Insert registrar person
-- Password: registrar123
INSERT INTO person (person_id, first_name, middle_name, last_name, personal_email, phone_number, join_date, password_hash, role_id)
VALUES (
    'AM.SC.REGISTRAR',
    'Rajesh',
    'Kumar',
    'Sharma',
    'registrar@amrita.edu',
    '9876543210',
    CURRENT_DATE,
    '677a16447906f63f1bbac5b30e7e8cf87b75c59bcad3f901a073ff42f026d70ee1c2f55b5a04f5e61cbacc6ef48b5aa4',
    (SELECT role_id FROM roles WHERE name = 'registrar')
);

INSERT INTO fee_details (fee_slab, fee_amount) VALUES
    (1, 50000),
    (2, 75000),
    (3, 100000),
    (4, 125000),
    (5, 150000);
