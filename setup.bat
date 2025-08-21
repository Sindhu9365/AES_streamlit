@echo off
echo =====================================
echo   Setting up AES Streamlit App...
echo =====================================

cd /d "%~dp0"
python -m venv venv
call venv\Scripts\activate
python -m pip install --upgrade pip
pip install -r requirements.txt
streamlit run aes_streamlit_app.py
pause
