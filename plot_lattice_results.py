import pickle
import matplotlib.pyplot as plt
from collections import defaultdict

def plot_graphs():
    RESULTS_FILE = 'lattice_benchmark_msb_results.pkl'
    
    try:
        with open(RESULTS_FILE, 'rb') as f:
            data = pickle.load(f)
            print(f"[-] Loaded data from {RESULTS_FILE}") #load data generated from auto_latticeattack
    except FileNotFoundError:
        print(f"[!] Error: File {RESULTS_FILE} not found. Please run auto_latticeattack.py") #prompt to run auto_latticeattack first
        return

    processed = {'LLL': defaultdict(list), 'BKZ': defaultdict(list)} #store entries by method and bits, cleaning the raw data

    for method in ['LLL', 'BKZ']:
        if method not in data: continue #safety check
        for entry in data[method]:
            bits = entry['bits'] #store by bit count
            processed[method][bits].append(entry)

    fig, (ax1, ax2) = plt.subplots(2, 1, figsize=(10, 12)) #setup the plot, subplots(2,1) means 2 rows, 1 column, size 10x12 inches
    
    colors = {'LLL': '#191970', 'BKZ': '#ff7f0e'} # colors: Blue for LLL, Orange for BKZ (high contrast)
    styles = {'LLL': '-', 'BKZ': '--'}  # line styles: -. for LLL, Dashed for BKZ (helps distinguish overlaps) will try to find better line styles to see overlaps
    
    for method in ['LLL', 'BKZ']:
        x_bits = [] #x axis: bits leaked (decreasing order)
        y_success_rate = [] #y axis 1: success rate (%)
        y_avg_time = [] #y axis 2: average time (seconds)
        
        sorted_bits = sorted(processed[method].keys(), reverse=True) #sort bits in descending order (more bits = easier)
        if not sorted_bits: continue

        for b in sorted_bits:
            entries = processed[method][b]
            total_runs = len(entries)
            if total_runs == 0: continue #safety check
            
            success_count = sum(1 for e in entries if e['success']) #count how many trials had success:True
            success_rate = (success_count / total_runs) * 100 #calculate success rate as percentage
            
            # Calculate Avg Time
            total_time = sum(e['time'] for e in entries)
            avg_time = total_time / total_runs #average time across all trials for that particular bit count
            
            x_bits.append(b)
            y_success_rate.append(success_rate)
            y_avg_time.append(avg_time)

        
        ax1.plot(x_bits, y_success_rate, #plot the top graph
                 label=f'{method}', 
                 color=colors[method], 
                 linestyle=styles[method], 
                 linewidth=3, # linewidth=2 make lines thick enough to see, can try 3
                 alpha=0.9) # alpha=0.9 makes them slightly transparent so you can see if they overlap
        
        
        ax2.plot(x_bits, y_avg_time, #plot the bottom graph
                 label=f'{method}', 
                 color=colors[method], 
                 linestyle=styles[method], 
                 linewidth=3, 
                 alpha=0.9)

    #graph 1 styles
    ax1.set_title('Attack Success Rate vs. Bits Leaked')
    ax1.set_xlabel('Bits Leaked (Higher is Easier)')
    ax1.set_ylabel('Success Rate (%)')
    ax1.set_ylim(-5, 105) 
    ax1.legend()
    ax1.grid(True, which='both', linestyle='--', linewidth=0.5)
    ax1.invert_xaxis() # 256 -> 4

    #graph 2 styles
    ax2.set_title('Average Execution Time vs. Bits Leaked')
    ax2.set_xlabel('Bits Leaked (Higher is Easier)')
    ax2.set_ylabel('Time (Seconds)')
    ax2.legend()
    ax2.grid(True, which='both', linestyle='--', linewidth=0.5)
    ax2.invert_xaxis() 

    plt.tight_layout()
    plt.show()
    print("[-] Graphs generated.")

if __name__ == "__main__":
    plot_graphs()
