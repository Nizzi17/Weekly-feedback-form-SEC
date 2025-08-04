import pymysql.cursors

class Config:
    MYSQL_CONFIG = {
        'host': 'localhost',
        'user': 'root',
        'password': '',
        'database': 'user_db',
        'charset': 'utf8mb4',
        'cursorclass': pymysql.cursors.DictCursor
    }
    EXCEL_FILE = 'data/staff_feedback.xlsx'
    ADMIN_ACTION_PASSWORD = "adminpass123"