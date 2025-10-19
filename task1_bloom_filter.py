import hashlib
import random
from typing import List, Dict, Union


class BloomFilter:
    """
    Bloom Filter implementation for checking password uniqueness.
    Uses multiple hash functions to minimize false positives.
    """
    
    def __init__(self, size: int = 1000, num_hashes: int = 3):
        """
        Initialize Bloom Filter.
        
        Args:
            size: Size of the bit array
            num_hashes: Number of hash functions to use
        """
        self.size = size
        self.num_hashes = num_hashes
        self.bit_array = [False] * size
        self.hash_seeds = [random.randint(1, 1000000) for _ in range(num_hashes)]
    
    def _hash(self, item: str, seed: int) -> int:
        """
        Generate hash value for an item using a specific seed.
        
        Args:
            item: String to hash
            seed: Seed for hash function
            
        Returns:
            Hash value
        """
        # Combine item with seed and hash
        combined = f"{item}_{seed}".encode('utf-8')
        hash_obj = hashlib.md5(combined)
        return int(hash_obj.hexdigest(), 16) % self.size
    
    def add(self, item: str) -> None:
        """
        Add an item to the Bloom Filter.
        
        Args:
            item: Item to add to the filter
        """
        if not item or not isinstance(item, str):
            return
            
        for seed in self.hash_seeds:
            index = self._hash(item, seed)
            self.bit_array[index] = True
    
    def contains(self, item: str) -> bool:
        """
        Check if an item might be in the Bloom Filter.
        Returns True if item might be present (with possible false positives).
        Returns False if item is definitely not present.
        
        Args:
            item: Item to check
            
        Returns:
            True if item might be present, False if definitely not present
        """
        if not item or not isinstance(item, str):
            return False
            
        for seed in self.hash_seeds:
            index = self._hash(item, seed)
            if not self.bit_array[index]:
                return False
        return True


def check_password_uniqueness(bloom_filter: BloomFilter, new_passwords: List[str]) -> Dict[str, str]:
    """
    Check uniqueness of new passwords using Bloom Filter.
    
    Args:
        bloom_filter: BloomFilter instance with existing passwords
        new_passwords: List of new passwords to check
        
    Returns:
        Dictionary mapping passwords to their uniqueness status
    """
    results = {}
    
    for password in new_passwords:
        if not password or not isinstance(password, str):
            results[password] = "некоректний"
            continue
            
        if bloom_filter.contains(password):
            results[password] = "вже використаний"
        else:
            results[password] = "унікальний"
            # Add the unique password to the filter for future checks
            bloom_filter.add(password)
    
    return results


if __name__ == "__main__":
    # Ініціалізація фільтра Блума
    bloom = BloomFilter(size=1000, num_hashes=3)

    # Додавання існуючих паролів
    existing_passwords = ["password123", "admin123", "qwerty123"]
    for password in existing_passwords:
        bloom.add(password)

    # Перевірка нових паролів
    new_passwords_to_check = ["password123", "newpassword", "admin123", "guest"]
    results = check_password_uniqueness(bloom, new_passwords_to_check)

    # Виведення результатів
    for password, status in results.items():
        print(f"Пароль '{password}' — {status}.")
