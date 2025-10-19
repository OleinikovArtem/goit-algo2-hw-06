import time
import re
import hashlib
import math
from typing import List, Set, Tuple


class HyperLogLog:
    """
    HyperLogLog implementation for approximate counting of unique elements.
    """
    
    def __init__(self, precision: int = 4):
        """
        Initialize HyperLogLog.
        
        Args:
            precision: Number of bits for bucket index (4-16)
        """
        self.precision = precision
        self.m = 2 ** precision  # Number of buckets
        self.buckets = [0] * self.m
        self.alpha = self._get_alpha()
    
    def _get_alpha(self) -> float:
        """Get alpha constant based on number of buckets."""
        if self.m == 16:
            return 0.673
        elif self.m == 32:
            return 0.697
        elif self.m == 64:
            return 0.709
        else:
            return 0.7213 / (1 + 1.079 / self.m)
    
    def _hash(self, item: str) -> int:
        """
        Hash function that returns a 32-bit integer.
        
        Args:
            item: String to hash
            
        Returns:
            32-bit hash value
        """
        hash_obj = hashlib.md5(item.encode('utf-8'))
        return int(hash_obj.hexdigest()[:8], 16)
    
    def add(self, item: str) -> None:
        """
        Add an item to the HyperLogLog.
        
        Args:
            item: Item to add
        """
        if not item or not isinstance(item, str):
            return
            
        hash_value = self._hash(item)
        
        # Get bucket index (first precision bits)
        bucket_index = hash_value & ((1 << self.precision) - 1)
        
        # Get remaining bits for leading zeros calculation
        remaining_bits = hash_value >> self.precision
        
        # Count leading zeros in remaining bits
        leading_zeros = 0
        if remaining_bits == 0:
            leading_zeros = 32 - self.precision
        else:
            # Count leading zeros using bit manipulation
            leading_zeros = 0
            temp = remaining_bits
            while temp & 1 == 0 and temp > 0:
                leading_zeros += 1
                temp >>= 1
        
        # Update bucket with maximum value
        self.buckets[bucket_index] = max(self.buckets[bucket_index], leading_zeros + 1)
    
    def count(self) -> int:
        """
        Estimate the number of unique elements.
        
        Returns:
            Estimated count of unique elements
        """
        # Calculate harmonic mean
        sum_inverse = sum(2 ** (-bucket) for bucket in self.buckets)
        if sum_inverse == 0:
            return 0
        
        raw_estimate = self.alpha * self.m * self.m / sum_inverse
        
        # Apply corrections for small and large estimates
        if raw_estimate <= 2.5 * self.m:
            # Small range correction
            zeros = self.buckets.count(0)
            if zeros != 0:
                return int(self.m * math.log(self.m / zeros))
        
        if raw_estimate > (1 << 32) / 30:
            # Large range correction
            return int(-(1 << 32) * math.log(1 - raw_estimate / (1 << 32)))
        
        return int(raw_estimate)


def load_log_data(filename: str) -> List[str]:
    """
    Load IP addresses from log file, handling errors gracefully.
    
    Args:
        filename: Path to log file
        
    Returns:
        List of IP addresses
    """
    ip_addresses = []
    ip_pattern = re.compile(r'^(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})')
    
    try:
        with open(filename, 'r', encoding='utf-8') as file:
            for line_num, line in enumerate(file, 1):
                line = line.strip()
                if not line:
                    continue
                    
                match = ip_pattern.match(line)
                if match:
                    ip_addresses.append(match.group(1))
                else:
                    # Skip invalid lines silently
                    continue
                    
    except FileNotFoundError:
        print(f"Файл {filename} не знайдено.")
        return []
    except Exception as e:
        print(f"Помилка при читанні файлу: {e}")
        return []
    
    return ip_addresses


def exact_count_unique_ips(ip_addresses: List[str]) -> Tuple[int, float]:
    """
    Count unique IP addresses using exact method (set).
    
    Args:
        ip_addresses: List of IP addresses
        
    Returns:
        Tuple of (unique_count, execution_time)
    """
    start_time = time.time()
    unique_ips = set(ip_addresses)
    end_time = time.time()
    
    return len(unique_ips), end_time - start_time


def hyperloglog_count_unique_ips(ip_addresses: List[str]) -> Tuple[int, float]:
    """
    Count unique IP addresses using HyperLogLog approximation.
    
    Args:
        ip_addresses: List of IP addresses
        
    Returns:
        Tuple of (estimated_count, execution_time)
    """
    start_time = time.time()
    
    hll = HyperLogLog(precision=4)
    for ip in ip_addresses:
        hll.add(ip)
    
    estimated_count = hll.count()
    end_time = time.time()
    
    return estimated_count, end_time - start_time


def compare_methods(filename: str) -> None:
    """
    Compare exact counting vs HyperLogLog for unique IP counting.
    
    Args:
        filename: Path to log file
    """
    print("Завантаження даних...")
    ip_addresses = load_log_data(filename)
    
    if not ip_addresses:
        print("Не вдалося завантажити дані з файлу.")
        return
    
    print(f"Завантажено {len(ip_addresses)} записів з лог-файлу.")
    
    print("\nВиконання точного підрахунку...")
    exact_count, exact_time = exact_count_unique_ips(ip_addresses)
    
    print("Виконання наближеного підрахунку (HyperLogLog)...")
    hll_count, hll_time = hyperloglog_count_unique_ips(ip_addresses)
    
    # Calculate error percentage
    error_percentage = abs(exact_count - hll_count) / exact_count * 100 if exact_count > 0 else 0
    
    # Display results
    print("\n" + "="*60)
    print("Результати порівняння:")
    print("="*60)
    print(f"{'Метод':<25} {'Унікальні елементи':<20} {'Час (сек.)':<15}")
    print("-"*60)
    print(f"{'Точний підрахунок':<25} {exact_count:<20} {exact_time:<15.2f}")
    print(f"{'HyperLogLog':<25} {hll_count:<20} {hll_time:<15.2f}")
    print("-"*60)
    print(f"Похибка HyperLogLog: {error_percentage:.2f}%")
    if hll_time > 0:
        print(f"Прискорення: {exact_time/hll_time:.2f}x")
    print("="*60)


if __name__ == "__main__":
    # Run comparison with large dataset
    compare_methods("lms-stage-access-large.log")
