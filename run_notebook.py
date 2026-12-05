"""Выполнить все ячейки заново текущим интерпретатором Python."""
from pathlib import Path
import sys
import nbformat
from nbclient import NotebookClient
from jupyter_client import KernelManager

root = Path(__file__).resolve().parent
path = root / 'Абаляев_Олег_ДЗ11.ipynb'
notebook = nbformat.read(path, as_version=4)
for cell in notebook.cells:
    if cell.cell_type == 'code':
        cell.outputs = []
        cell.execution_count = None
manager = KernelManager(kernel_name='python3', transport='tcp', ip='127.0.0.1')
manager.kernel_spec.argv = [sys.executable, '-m', 'ipykernel_launcher', '-f', '{connection_file}']
client = NotebookClient(notebook, km=manager, timeout=120,
                        resources={'metadata': {'path': str(root)}})
try:
    client.execute()
finally:
    if manager.has_kernel:
        manager.shutdown_kernel(now=True)
nbformat.validate(notebook)
nbformat.write(notebook, path)
print('Выполнено ячеек:', sum(cell.cell_type == 'code' for cell in notebook.cells))
print(path)
