import os
import sys
from pathlib import Path

# The source folder itself is the authguard Python package on this Desktop copy.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from AuthGuard_Submission import create_app

app = create_app()

if __name__ == '__main__':
    app.run(host='127.0.0.1', port=int(os.getenv('AUTHGUARD_PORT', '5000')), debug=False)
