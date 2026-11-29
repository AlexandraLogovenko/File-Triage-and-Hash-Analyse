COMP H2702 - File Triage & Hash Analyse Project

This project was create to analyse files, find and collect file information, calculate SHA-256 hashes and check it by reference hashes

Functuanality: 
Automatically find all sample files inside folder.
Show name of the file( filename ) and location of the file( file path)
Show file size in bytes.
Show extension
Show last modified time
Calculate SHA-256 hash
Check hash with reference hash
Classify files into KNOWN and UNKNOWN files
Group duplicate by hash
Handle missing files and invalid data
Saving results into JSON file format
Use of alternative folder without changing source code 

Requirments: 
Python 3
VSC (Visual studio code)

Python libraries:
pathlib: working with files and folders
datetime: showing last modifing time
hashlib: calculating SHA-256 hash
csv: reading hashes_reference.csv
json: saving the results 
sys: selecting different folder, able to use alternative folder without changing source code

Project Files and Folders:
data/ - original sample files
reports/ - generated JSON file format
test_data/ - alternative folder for testing
main.py - main Python program
README.md - project information, instruction and navigation

The data folder contains:
hashes_reference.csv
README.txt
sample_a.txt
sample_b.txt
sample_c.txt
sample_d.bin
sample_e.bin

How to run:
Open the terminal inside main Python program
To analyse the original sample files:
python main.py
To analyse alternative folder:
python main.py test_data
To test error handling with a missing folder:
python main.py missing_folder

OUTPUT:
The program results showing in the terminal and saves result ito JSON file report:
reports/triage_summary.json
The triage summary contains 
total analysed files
number of known files
number of unknown files
number of HIGH Priority level files
number of LOW Priority level files
Duplicated groups
Duplicated hash
Detail duplicated file information 

Results:
Files Analysed: 5
Known Files: 3
Unknown Files: 2
HIGH priority files: 2
LOW priority files: 3
Duplicated Groups: 1
Duplicate hash: 0682153a5a559dbbb265e02db83455d4f8ae7a0121643439055280d289c437ad
File: data\sample_a.txt
File: data\sample_b.txt

Important notes:
KNOWN means hash exists in the reference CSV file
UNKNOWN means hash was not found in the reference CSV file
Two files can have different names but identical SHA-256 hashes
Duplicate detection help to avoid analyse identical file information
Known file is not automatically safe
Unknown file is not automatically malicious
Hashing does not prove if file is safe or not
Classification depends on the available reference hashes