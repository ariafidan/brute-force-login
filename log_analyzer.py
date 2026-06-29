from datetime import datetime

THRESHOLD = 5 #count of failures before flagging an ip
WINDOW = 300 #time span in seconds (5 min) it is given in seconds because we substract time until the seconds
#for our flag to fire there needs to be 5 failures in 5 min 
failures = {} #the dictionary

with open("sample_login_log.txt", "r") as f:
    for line in f:
        parts = line.split("|") #splits wherever there is "|" so we can get the parts

        if len(parts) != 4: #if not exactly 4 pieces program might crash
            continue #skip in that case, move to next line.
        
        # convert the timestamp text into a real datetime so we can do time math.
        # strptime: first argument is the text, second is the format
        # (year-month-day hour:minute:second). If the text is garbled,
        # it raises ValueError, which we catch below.
        try:
            timestamp = datetime.strptime(parts[0].strip(), "%Y-%m-%d %H:%M:%S")
        except ValueError: # if the value is not a valid date
            continue        # timestamp was not an actual date, so skip this line
        ip = parts[1].strip() #ip of user
        event = parts[2].strip() #LOGIN_FAILED OR SUCCESS
        user = parts[3].strip() #USERNAME

        if event == "LOGIN_FAILED":
            if ip not in failures: #if ip was never seen before 
                failures[ip] = [] # it starts a list of ips of failures, without repeating
            
            failures[ip].append(timestamp) #we need to see the actual timestamps of each failure
            #this creates a list of timestamps for each ip in the dectionary of failures
            #print(failures) #control of the dic that no successfull atttempt is printed

 # importnt. we detect once everything is gathered not inside the loop. because otherwise we will have too many repeated outputs.
 # because for every failure line, we will be running the entire detection over the whole dictionary. same ip gets flagged multiple times.          
for ip in failures:
    times = failures[ip]
    times.sort()

    if len(times) < THRESHOLD:
        continue  ## we skip to the next ip
    #because the amount of failures are less than the threshold.

    # only ip´s with 5+ failures reach here
    for i in range(len(times) - (THRESHOLD - 1)): # it is only logical to loop len - threshold -1 times
        # when threshold is 5, and len is 7 , we will be checking only 3 times. 1 to 4, 2 to 5, 3 to 6 indexes.
        first = times[i]
        last = times[i + (THRESHOLD - 1)]
        gap = (last - first).total_seconds()
        if gap <= WINDOW:
            print("!! Possible brute-force from", ip)
            print("  ", THRESHOLD, "failures in", gap, "seconds")
            break # breaks and goes to the next ip
        