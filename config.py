import os
from dotenv import load_dotenv

load_dotenv()

class Config:
    SECRET_KEY = os.getenv('SECRET_KEY', 'cybershield-secret-2024')
    SQLALCHEMY_DATABASE_URI = 'sqlite:///cybershield.db'
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    VIRUSTOTAL_API_KEY = os.getenv('VIRUSTOTAL_API_KEY', '')