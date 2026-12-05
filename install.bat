@echo off
python -m pip install --upgrade pip
python install_wheels.py
python train_models.py
echo Installation complete!
pause
