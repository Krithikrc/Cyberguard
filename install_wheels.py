import os
import subprocess
import sys

def install_wheels():
    wheels = [
        'spacy-3.6.0-cp310-cp310-win_amd64.whl',
        'numpy-1.24.3-cp310-cp310-win_amd64.whl',
        'scikit-learn-1.3.0-cp310-cp310-win_amd64.whl'
    ]
    
    for wheel in wheels:
        print(f'Installing {wheel}...')
        try:
            subprocess.run([sys.executable, '-m', 'pip', 'install', wheel], check=True)
        except subprocess.CalledProcessError as e:
            print(f'Error installing {wheel}: {e}')

def main():
    print('Installing pre-built wheels...')
    install_wheels()
    print('Installing remaining requirements...')
    subprocess.run([sys.executable, '-m', 'pip', 'install', '-r', 'requirements.txt'], check=True)
    print('All dependencies installed successfully!')

if __name__ == '__main__':
    main()
