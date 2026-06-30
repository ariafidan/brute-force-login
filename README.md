# Brute-Force Login Detector 
A python tool that detects possible brute-force attacks.

<img width="694" height="136" alt="example_output" src="https://github.com/user-attachments/assets/86bdf9ce-a9be-4307-9c83-9fcb26a9d683" />


## How it works
The algorithm works by determining a possibility of a brute force attack by checking the count of occurrence of failures(5 or more) in a specific time window(5 minute sliding windows). Counting only failures is not enough. A few failures spreaded over days is normal. What signals an attack is  many failures *clustered closely in time*, so that the tool checks time and count of failures together.

## How to run

```

python log_analyzer.py
```

## Example output:

```
!! Possible brute-force from 203.0.113.42
   5 failures in 15.0 seconds
!! Possible brute-force from 203.0.113.99
   5 failures in 17.0 seconds
```

## Possible improvements:

- Flag accounts targeted by **multiple different IPs**, which can indicate a distributed attack.
- Accept the log filename as a command-line argument, so any log file can be analyzed (using `sys.argv`)



