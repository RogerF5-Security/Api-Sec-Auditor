import os
import sys

# Permite importar el paquete sin instalarlo (ejecución directa de pytest).
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
