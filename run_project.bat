@echo off
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo Creating virtual environment...
  py -m venv .venv
)
if not exist ".venv\Scripts\python.exe" (
  echo Could not create the virtual environment. Check your approved Python installation.
  pause
  exit /b 1
)
if not exist "models\phishing_model.joblib" (
  echo Installing dependencies and training the model. If your device blocks installation, contact your administrator.
  .venv\Scripts\python.exe -m pip install -r requirements.txt
  if errorlevel 1 pause & exit /b 1
  .venv\Scripts\python.exe train_model.py
  if errorlevel 1 pause & exit /b 1
)
.venv\Scripts\python.exe app.py
pause
