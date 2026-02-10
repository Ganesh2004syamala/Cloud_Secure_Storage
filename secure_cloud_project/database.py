import pymysql

def get_db():
    return pymysql.connect(
        host="localhost",
        user="root",
        password="2125",
        database="securestorage",
        cursorclass=pymysql.cursors.DictCursor
    )
