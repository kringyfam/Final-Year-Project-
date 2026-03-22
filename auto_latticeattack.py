#auto lattice attack for MSB

import time
import random 
import pickle
import sys
import math

from fpylll import LLL, BKZ, IntegerMatrix, FPLLL

import ecdsa_lib

import os

# Set fpylll to use high-precision MPFR math to prevent the Babai infinite loop error
FPLLL.set_precision(2048)

TIME_THRESHOLD = 5 * 60 * 60 # can edit this to set the number of hours, default is 24 hours
NUM_SIGNATURES = 1000  # number of signatures to use for each bit leakage level, can be adjusted but just needs to be more than check_min_sigs
NUM_TRIALS = 10 #how many times to test each bit level per run.
STEPS = 2 #define the number of steps to reduce between each bit level
CURVE_NAME = "SECP256R1"  # curve to attack, can be changed to any curve supported by ecdsa_lib

#Attack parameters
MINIMUM_BITS = {
    'SECP224R1': 3,
    'SECP256K1': 3,
    'SECP256R1': 3,
    'SECP384R1': 5,
    'SECP521R1': 6,
}  # minimum number of bits for attack to work is 4 (3+1) for secp224r1, secp256r1 and secp256k1. 6 (5+1) bits for secp384r1 and 7 (6+1) bits for secp521r1. is one less because of python's 0-indexing, it will stop one bit before what is stated
RECOVERY_SEQUENCE = [15, 20, 30, 40, 50] #block sizes to try for BKZ, default smallest is 15
SIGNATURES_NUMBER_MARGIN = 1 #safety margin to add slightly more signatures than needed

def build_matrix(sigs, num_bits): #construct lattice for the hidden number problem with MSB leakage
    num_sigs = len(sigs) #number of signatures, m
    n_order = ecdsa_lib.curve_n(CURVE_NAME)
    curve_size = ecdsa_lib.curve_size(CURVE_NAME)
    curve_card = 2 ** curve_size #cardinality of the curve group, max no. of possible values for k

    lattice = IntegerMatrix(num_sigs + 2, num_sigs + 2) #lattice dimension is m + 2

    kbi = 2 ** num_bits #2^no. of bits to leak (scale of the known part of k), it is used to scale the lattice by the no. of leaked bits

    inv = ecdsa_lib.inverse_mod #modular inverse function from ecdsa_lib

    for i in range(num_sigs):
        lattice[i, i] = 2 * kbi * n_order #diagonal entries

        r = sigs[i]['r']
        s = sigs[i]['s']
        hash_i = sigs[i]['hash']
        kp = sigs[i]['kp'] #kp represents the integer digits of leaked bits, so if 3 bits of k leaked and the 3 bits are 111, then kp = 7

        s_inv = inv(s, n_order) # s^-1 mod n

        ti = (r * s_inv) % n_order #coefficient (ti) for the private key d
        gi = ((kp * (curve_card // kbi)) - (hash_i * s_inv)) % n_order #coefficient gi = a - (s^-1 * hash)

        lattice[num_sigs, i] = 2 * kbi * ti 

        lattice[num_sigs + 1, i] = (2 * kbi * gi) #+ n_order)
        # 2 * kbi is used to scale a to roughly match the size of the private key d, this makes lattice reduction more effective
        # a = kp * (curve_card // kbi)-> this shifts the known bit value to the top, getting the VALUE (7 vs 7000) of a, since we know the MSB bits of k)
        # +n_order to ensure positivity

    #weights for the last 2 columns
    lattice[num_sigs, num_sigs] = 1
    lattice[num_sigs + 1, num_sigs+ 1] = n_order

    return lattice

def reduce_lattice(lattice, method = 'BKZ', block_size=None):
    start = time.time() #start the timer
    if method == 'LLL':
        LLL.reduction(lattice, delta = 0.99)
    elif method == 'BKZ':
        #LLL.reduction(lattice) #LLL is here for the infinite babai loop error, used for debugging
        try:
            BKZ.reduction(lattice, BKZ.Param(block_size = block_size, auto_abort = True), float_type='mpfr', precision=2048)
        except RuntimeError as e:
            print(f"[!] BKZ stability warning (Skipping): {e}")
            pass
    else:
        raise ValueError("Unknown reduction method. Use 'LLL' or 'BKZ'.")

    duration = time.time() - start
    return lattice, duration

def check_solution(lattice, target_pubkey):
    n_order = ecdsa_lib.curve_n(CURVE_NAME)

    #for lattice reduction, the shortest vector is expected to be in one of the rows
    #we check the second-to-last column (index -2) for the private key candidate
    for row in lattice:
        candidate = row[-2] % n_order #private key candidate is in the second last column, why second last column? i stated it in the report.

        if candidate <= 0: continue #skip if 0 or negative

        #check the candidate if continue
        cand_pub = ecdsa_lib.privkey_to_pubkey(candidate, CURVE_NAME)
        if cand_pub == target_pubkey:
            return candidate #return the found private key
        
        
        candidate_neg = n_order - candidate #checks for the complement of d
        cand_pub_neg = ecdsa_lib.privkey_to_pubkey(candidate_neg, CURVE_NAME)
        if cand_pub_neg == target_pubkey:
            return candidate_neg #return the found private key
        
    return None #no valid private key found

def min_sigs_required(num_bits): #calculate minimum number of signatures required for attack to work
    curve_size = ecdsa_lib.curve_size(CURVE_NAME)
    #calculated = int(SIGNATURES_NUMBER_MARGIN * 4/3 * curve_size / num_bits) #this is the heuristic formula for no. of signatures
    return int(SIGNATURES_NUMBER_MARGIN * 4/3 * curve_size / num_bits) +1  #this is the heuristic formula for no. of signatures
    #trying +1 causes babai error
    #add a ceiling


def generate_test_data(fixed_sigs_count, bits_to_leak): #generate automated test data with fixed number of signatures and bits to leak
    n_order = ecdsa_lib.curve_n(CURVE_NAME)
    curve_size = ecdsa_lib.curve_size(CURVE_NAME)

    priv_int = random.randrange(1, n_order) #this is the private key
    pub_point = ecdsa_lib.privkey_to_pubkey(priv_int, CURVE_NAME) #this is the public key, a point on the curve

    signatures = [] #create a list to hold the generated signatures and their associated data

    for _ in range(fixed_sigs_count):
        msg = f"Hello_World{random.random()}".encode() #generate random decimal for each message, this ensures the hashes are different
        h_int = ecdsa_lib.sha2_int(msg) #hash of the message sha256
        
        r, s, k = ecdsa_lib.ecdsa_sign_kout(h_int, priv_int, CURVE_NAME) #generate signature with random k

        #MSB leakage logic: shift k to the right to keep only the top 'bits_to_leak', eg if leak bits = 3, k is 256 bits, we shift right by 256-3 = 253 to "delete" the unknown bits. we only want the value of the leaked bits.
        shift_amount = curve_size - bits_to_leak
        kp = k >> shift_amount #again, kp is the integer value of the leaked bits

        signatures.append({
            'r': r, #signature component
            's': s, #signature component
            'hash': h_int,#hash of the message
            'kp': kp #leaked bits value
        })

    return priv_int, pub_point, signatures

def run_auto_attack(signatures, pub_point, bits, method = 'LLL'):
    n_required = min_sigs_required(bits)

    if n_required > len(signatures):
        print(f"Not enough signatures for {bits} bits leakage. Required: {n_required}, Available: {len(signatures)}")
        return False, 0, 0
    
    sigs_subset = random.sample(signatures, n_required) #randomly sample required number of signatures
    mat = build_matrix(sigs_subset, bits) #build the lattice

    start_total = time.time()

    if method == 'LLL':
        reduce_mat, reduction_time = reduce_lattice(mat, 'LLL')
        found_key = check_solution(reduce_mat, pub_point)
        total_time = time.time() - start_total
        return (found_key is not None), total_time, 1
    
    elif method == 'BKZ':
        found_key = None
        tries = 0
        for block_size in RECOVERY_SEQUENCE:
            tries += 1
            reduce_mat, reduction_time = reduce_lattice(mat, 'BKZ', block_size)
            found_key = check_solution(reduce_mat, pub_point)
            if found_key:
                break

        total_time = time.time() - start_total
        return (found_key is not None), total_time, tries
    
    return False, 0, 0

def benchmark_suite():
    RESULTS_FILE = 'lattice_benchmark_msb_results.pkl' #file to save results 
    #formatting for output
    print(f"[-] Starting Lattice ECDSA Benchmark Attack (MSB Leakage)")
    print(f"[-] Time Limit: {TIME_THRESHOLD / 3600:.2f} hours")
    print(f"[-] Number of signatures: {NUM_SIGNATURES} signatures")
    print(f"[-] Curve: {CURVE_NAME}")
    print("-" * 80)
    print(f"{'Bits':<6} | {'Method':<10} | {'Status':<10} | {'Time (s)':<10} | {'Tries':<5}")
    print("-" * 80)

    #load existing data if the file exists
    # if os.path.exists(RESULTS_FILE):
    #     print(f"[-] Loading existing results from {RESULTS_FILE}...")
    #     with open(RESULTS_FILE, 'rb') as f:
    #         results = pickle.load(f)

    # else:
    #     print(f"[-] No existing results found. Starting fresh benchmark...")

    start_script_time = time.time()
    results = {'LLL': [], 'BKZ': []}

    min_bits = MINIMUM_BITS[CURVE_NAME] #get the minimum bits for the selected curve from the dictionary
    bit_range = list(range(ecdsa_lib.curve_size(CURVE_NAME), min_bits, -STEPS)) #from no. of curve bits down to minimum bits, step -2
    #bit_range = list(range(256, 32, -STEPS)) #used for debugging

    for bits in bit_range:
        if time.time() - start_script_time > TIME_THRESHOLD:
            print("[-] Time limit reached for the entire benchmark suite. Exiting.") #if it takes longer than time threshold
            break

        for _ in range (NUM_TRIALS):

            priv_int, pub_point, signatures = generate_test_data(NUM_SIGNATURES, bits)

            for method in ['LLL', 'BKZ']:
                success, duration, tries = run_auto_attack(signatures, pub_point, bits, method)
                status = "SUCCESS" if success else "FAIL"
                print(f"{bits:<6} | {method:<10} | {status:<10} | {duration:<10.4f} | {tries:<5}")

                results[method].append({
                    'bits': bits,
                    'success': success, #true or false
                    'time': duration,
                    'tries': tries, #bkz tries, for LLL this will always be 1
                    'timestamp': time.time() #useful for sorting later
                })
                sys.stdout.flush()

        with open(RESULTS_FILE, 'wb') as f:
            pickle.dump(results, f) #save results to pickle file for plotting
            print(f"[-] Data saved for {bits} bits.")

        print("\n[-] Benchmarking completed.")

if __name__ == "__main__":
    try:
        benchmark_suite()
    except KeyboardInterrupt:
        print("\n[-] Benchmarking interrupted by user.")