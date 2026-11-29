#File Triage and Hash Analysis
#Run: python main.py, and alternative folder: python main.py test_data and error missin folder : python main.py missing_folder

#import(python modules) from(takes specific tool)
from pathlib import Path #pathlib module working with files, folders and their location
from datetime import datetime #help work with time and dates
import hashlib #calculating file hashes
import csv #used to read and write 
import json #safes information in JSON
import sys #helps to use command argument 

#find files in selected folder
def find_files(folder): #def define function, find_files name we ive function
    files = [] #stores files paths in list
    for path in folder.rglob("*"): #rglob searches folders and its subfolders
        if path.is_file(): # checks if path is file not folder
            if path.name not in ["README.txt","hashes_reference.csv"]: #skips readme and reference lists
                files.append(path) #add file path into list
    return files #return files to the back of function

#Takes file metadata
def get_file_metadata(file): #creates function that collects file metadata 
    info = file.stat() # gets information about file and stat()provides size and timestamps
    metadata ={"filename": file.name,"path":str(file), "extension": file.suffix, "size": info.st_size,"modified": str(datetime.fromtimestamp(info.st_mtime))}#creates metadata dictinary and stores information about data
    return metadata #return collected metadata information 


#calculating the SHA-256 in files
def hash_file(filepath): #creating function that calculate the hash of the file
    hash_obj = hashlib.sha256() #creating sha-256 object 
    with open(filepath,"rb") as f: #opens file in rb"read","bytes" 
        file_data = f.read()# read everuthin in file 
    hash_obj.update(file_data)
    return hash_obj.hexdigest()#return sha-256 in hexadecimal text

#load the reference csv file
def load_reference_hashes(filename): # creates function that load hashes from reference hash
    reference_hashes = {} # creates dictinary 
    try:
        with open(filename, "r") as f: #open file in "r" read mode
            reader = csv.DictReader(f)#reading csv as dictionary 
            for row in reader: 
                file_hash = row["sha256"].strip().lower()#gets hash from sha-256 and strip() remove extra space and lower()make letters to lowercase
                label = row["label"].strip() #gets label from file and strip() remove extra space 

                if len(file_hash) != 64: #check if hash contain 64 characters exactly 
                    print("Error: Invalid SHA-256 length")
                    return None#stops the function 

                elif label == "": #checks if label is empty
                    print("Error: Missing reference label")
                    return None

                #check if character is hexadecimal digit
                for character in file_hash: # checks characters in file hash
                    if character not in "0123456789abcdef": # checks if hash contain character that is not in hexadecimal digit
                        print("Error: Invalid SHA-256 character")
                        return None

                reference_hashes[file_hash] = label # adds matching file hash and reference hash and label
    #finding missing or error data
    except Exception as e:
        print("Error reading reference CSV:", e)
        return None

    if len(reference_hashes) == 0: # check if reference hash is empty 
        print("Error: No reference hashes found")#stops if hashes is empty
        return None
    return reference_hashes # return the dictionary with matching hashes 

def file_classify(file_hash, reference_hashes):#creates a function that calculates file hash and reference hash 
    if file_hash in reference_hashes:#chechs for hash in reference 
        return "KNOWN / REFERENCE MATCH" # returns known if hash is in reference hash
    else:
        return "UNKNOWN" # returns unknown if hash is not in reference hash 
    #creating a function that checks file status 
def file_priority(status): 
    if status =="UNKNOWN": # checks if file classified 
        return"HIGH"# gives priority status 
    else:
        return"LOW"#gives priority status 
    
def duplicatesfinder(results):#creates a function that finding duplicated hashes 
    groups = {} #creating group file paths by sha-256 hash
    duplicates = {} #create and stores duplicates 

    for file in results:#checks analysed files 
        file_hash = file["sha256"] #calculated hash from file
        if file_hash in groups: #checks if group with hash is already exists 
            groups[file_hash].append(file["path"])#adds filepath to existing group
        else:
            groups[file_hash] = [file["path"]]# creating a group with file path that have a file with path 

    for file_hash, paths in groups.items():#checks file path and hash
        if len(paths) > 1: #checks if more that 1 file have the same path(hash)
            duplicates[file_hash] = paths #saves duplicated group 

    return duplicates # return all duplicated groups 

#print and save summary
def triagesummary(results, duplicates): #creates function that chechs results and duplicates groups
    #count files
    known = 0
    unknown = 0

    for file in results: #checks analysed files
        if file["classification"] == "KNOWN / REFERENCE MATCH": # checks if file classification is knwon/match
            known = known + 1 #increase known by 1 
        else:
            unknown = unknown + 1 #increase unknown by 1 
    #string
    hash_meaning = "A matching SHA-256 hash is a strong evidence of identical file content"
    #list
    limitations = ["A matching hash does not prove if file is safe or not,its also cannot tell you who modified a file"
                   "a hash can identify identical file information but cannot guarantee that an unknown file is safe"]
    priority_meaning = "HIGH: First check UNKNOWN files. LOW: Files that KNOWN in low priority"
    #creating a report with all information
    report = {"total_files": len(results), #stores number of total analysed files 
              "known_files": known, #stores number of known files
              "unknown_files": unknown,#stores number of unknown files
              "high_priority":unknown, #number of HIGH Priority level files
              "low_priority": known, #number of LOW Priority level files
              "priority_meaning": priority_meaning, #have explanation of priority
              "hash_meaning": hash_meaning, # explanation of hash meaning
              "limitations": limitations,
              "duplicate_groups": len(duplicates),#checks how many duplicated groups 
              "files": results, #have all analysed filesinformation
              "duplicates": duplicates}#stores files hash details and duplicate information
    #displays information in terminal
    print("========Triage Summary========")
    print("Files Analysed", len(results))
    print("Known Files:", known)
    print("Unknown Files:", unknown)
    print("HIGH priority files:", unknown)
    print("LOW priority files:", known)
    print("Duplicated Groups:", len(duplicates))

    for file_hash, paths in duplicates.items(): #showing duplicates with matchin paths
        print("Duplicate hash:", file_hash) #showing duplicated hash
        for path in paths: #check path in duplicated group
            print("File:", path) # showing a location of each duplicated group
    #displays information in terminal
    print("========Cybersecurity Interpretation========")
    print(priority_meaning)
    print(hash_meaning)
    print("Limitations:")
    for limitation in limitations: # check each line and print one line at time
        print("-", limitations)
    try:
        #write report as json, and can replace previous report
        with open("reports/triage_summary.json", "w") as f: # in writing mode "w"
            json.dump(report, f)#saves analysis into JSON

        print("Reports saved: reports/triage_summary.json.") #tells user that report saved successfully 

    except IOError as e: #handle problem, if writing report is not successfull 
        print("Could not save report:", e)#tells user a problem instead of crashing 

def main(): #main program
    if len(sys.argv) > 1: #list command-line argument 
        folder = Path(sys.argv[1])
    else:
        folder = Path("data")#use data as default folder 

    try:
        #checks if folder exist 
        if not folder.is_dir():#checks if folder exists 
            print("Error: Folder not found:", folder)#display error 
            return
        files = find_files(folder)
    except IOError as e:#catches error 
        print("Error accessing folder:", e)#showing error information to user
        return

    if len(files) == 0: #check if file is empty 
        print("Error: No sample files found")#showing error information to user 
        return

    #use original reference list
    reference_hashes = load_reference_hashes("data/hashes_reference.csv")#Loads and checks saved reference hashes from a CSV file.

    if reference_hashes is None: #Checks if reference file failed and returned empty 
        print("Cannot continue without valid reference data.")#displays error to the user
        return
    #Displays infromation in terminal 
    print("=== File Triage and Hash Analysis ===")
    print("Target folder:", folder) #showing which folder is analysed 
    print("Reference hashes loaded:", len(reference_hashes))#showing how many hash loads was loaded 

    #have successful file results
    results = []

    for file in files:#checks all files
        try:
            #collect metadata, hash, file and status ans stores them 
            metadata = get_file_metadata(file)
            file_hash = hash_file(file)
            status = file_classify(file_hash, reference_hashes)
            metadata["sha256"] = file_hash #added to the metadata dictionary
            metadata["classification"] = status #added to the metadata classification
            metadata["priority"] = file_priority(status) #adds HIGH or LOW priority
            results.append(metadata)#adds result for each analysed file

            #Showing all metadata and value and displays it to the user
            print("-------------------------")
            print("Filename:", metadata["filename"])
            print("Extension:", metadata["extension"])
            print("Size:", metadata["size"], "bytes")
            print("Last modified:", metadata["modified"])
            print("SHA-256:", file_hash)
            print("Classification:", status)
            print(file_priority(status))

        #find error 
        except IOError as e:
            print("Could not read file:", file)#showing error to user 
            print("Error:", e)

    #proccessing and saving report
    duplicates = duplicatesfinder(results)#finds duplicates inn results and saves them
    triagesummary(results, duplicates)#creates the final JSON report

if __name__ == "__main__":
    main()
